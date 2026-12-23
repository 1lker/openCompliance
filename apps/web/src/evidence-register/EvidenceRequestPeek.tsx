import { evidenceText } from "../evidence/messages";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlEvidenceSubmission from "../controls/ControlEvidenceSubmission";
import { EvidenceRequestStatus, hasRequestHistory, RequestHistory, ReviewFacts, SubmittedBy } from "../controls/EvidenceRequestFacts";
import EvidenceRequestReviewForm from "../controls/EvidenceRequestReviewForm";
import {
  awaitsSubmission,
  closedRequestMessage,
  coveredBeforeAnswer,
  evidenceRequestKeys,
  readEvidenceRequest,
  readReviewSubject,
  reassignEvidenceRequest,
  reviewEvidenceRequest,
  submissionIds,
  submitEvidenceRequest,
  type EvidenceChoice,
  type EvidenceRequest,
  type ReviewDraft,
  type SubmissionIds,
} from "../controls/evidenceRequestTransport";
import { controlHref } from "../controls/links";
import ManualEvidenceDetails from "../controls/ManualEvidenceDetails";
import ReassignEvidenceRequestDialog from "../controls/ReassignEvidenceRequestDialog";
import { submissionFailure } from "../controls/RequestSubmissionDrawer";
import { ControlScopeError } from "../controls/transport";
import { invalidateControlData } from "../controls/useControlRegister";
import { PrecheckNotes, useSubmissionPrecheck } from "../evidence-documents/PrecheckNote";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts, ListRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { MANAGE_CONTROL_REQUIRES, meets, reachesSection } from "../workspace-session/capabilities";
import DueDateDialog from "./DueDateDialog";
import { groupRequirements } from "./requirements";
import type { RegisterPeekTarget } from "./route";
import { changeDueDates, type RegisterRequest } from "./transport";
import { PeekNotFound } from "../ui/states";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

type PeekAction =
  | { kind: "submit" }
  | { kind: "reassign" }
  | { kind: "due" }
  | { kind: "review"; source: EvidenceRequest };

/**
 * In-place peek over `Evidence › Requests` (DESIGN.md Pattern 1): keeps the register mounted and
 * Evidence active in the rail while showing status, control context, submission, internal review,
 * related requests, history, and in-place Submit / Review / Reassign / Change due date actions.
 */
export default function EvidenceRequestPeek({
  access,
  target,
  summary,
  isOpen,
  onClose,
  onSelectRequest,
  onPrevious,
  onNext,
  hasNavigation,
  onMutated,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  target: RegisterPeekTarget | null;
  summary?: RegisterRequest;
  isOpen: boolean;
  onClose: () => void;
  onSelectRequest: (next: RegisterPeekTarget) => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onMutated: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [action, setAction] = useState<PeekAction>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [reviewSubject, setReviewSubject] = useState<EvidenceRequest>();
  const [reviewNeedsRefresh, setReviewNeedsRefresh] = useState(false);
  const mutation = useRef<AbortController | null>(null);
  const requestKeyRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const submissionKeys = useRef<SubmissionIds | undefined>(undefined);

  const focusKey = target ? `${target.controlId}:${target.id}` : null;
  const [shownKey, setShownKey] = useState(focusKey);
  if (shownKey !== focusKey) {
    setShownKey(focusKey);
    setAction(undefined);
    setError("");
    setReviewSubject(undefined);
    setReviewNeedsRefresh(false);
  }

  useEffect(() => () => mutation.current?.abort(), []);

  const detail = useQuery({
    queryKey: target ? evidenceRequestKeys.detail(access, target.controlId, target.id) : ["evidence-request", "idle"],
    enabled: Boolean(target && isOpen),
    retry: false,
    queryFn: ({ signal }) => {
      if (!target) throw new ControlScopeError();
      return readEvidenceRequest(access, target.controlId, target.id, withRequestTimeout(signal));
    },
  });

  useEffect(() => {
    const failure = detail.error;
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChange(failure);
    } else if (failure instanceof ControlScopeError) {
      onAccessChange();
    }
  }, [detail.error, onAccessChange]);

  const request = detail.data;
  const precheck = useSubmissionPrecheck(access, request);
  const unavailable = detail.isError && (
    detail.error instanceof ControlScopeError
    || (detail.error instanceof ApiError && (detail.error.status === 400 || detail.error.status === 404))
  );

  function syncRequest(saved: EvidenceRequest) {
    if (target) {
      queryClient.setQueryData(evidenceRequestKeys.detail(access, target.controlId, target.id), saved);
    }
    onMutated();
  }

  function handleScopeFailure(failure: unknown): boolean {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChange(failure);
      stopUnlessDeferred(onClose);
      return true;
    }
    if (failure instanceof ControlScopeError) {
      onAccessChange();
      onClose();
      return true;
    }
    return false;
  }

  function openAction(next: PeekAction) {
    if (mutation.current || action) return false;
    setError("");
    toast.clearFailures();
    setAction(next);
    return true;
  }

  function closeAction() {
    if (mutation.current) return;
    setError("");
    setAction(undefined);
    setReviewSubject(undefined);
  }

  async function run(operation: (signal: AbortSignal) => Promise<void>, onFailure: (failure: unknown) => void) {
    if (mutation.current) return;
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    try {
      await operation(withRequestTimeout(controller.signal));
    } catch (failure) {
      if (!controller.signal.aborted) onFailure(failure);
    } finally {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function saveSubmission(current: EvidenceRequest, choice: EvidenceChoice) {
    if (mutation.current || action?.kind !== "submit" || !awaitsSubmission(current)
      || !current.assigneeActive || current.assigneeMemberId !== access.memberId) return;
    const ids = submissionIds(submissionKeys.current, current, choice);
    submissionKeys.current = ids;
    void run(async (signal) => {
      const saved = await submitEvidenceRequest(access, current, choice, ids, signal);
      if (signal.aborted) return;
      submissionKeys.current = undefined;
      syncRequest(saved);
      setAction(undefined);
      toast.done(evidenceText("evidence.evidenceSubmitted"));
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_request_assignee_required" || code === "evidence_request_already_submitted" || code === "evidence_request_covered") {
        setAction(undefined);
        void detail.refetch();
        toast.failed(code === "evidence_request_assignee_required"
          ? evidenceText("evidence.onlyTheAssignedMemberCanSubmitEvidence")
          : closedRequestMessage(code === "evidence_request_covered"));
      } else if (handleScopeFailure(failure)) {
        return;
      } else if (code === "evidence_date_after_upload" || code === "evidence_date_outside_period") {
        setError(submissionFailure(code));
      } else if (code === "request_id_reused") {
        submissionKeys.current = undefined;
        setError(evidenceText("evidence.thisRequestConflictsWithASavedOperation"));
      } else {
        setError(evidenceText("evidence.couldNotSubmitEvidenceTryAgain"));
      }
    });
  }

  function saveReassignment(current: EvidenceRequest, input: { assigneeMemberId: string; reason: string }) {
    if (mutation.current || action?.kind !== "reassign") return;
    const key = JSON.stringify({ reassign: current.id, input });
    if (requestKeyRef.current?.key !== key) requestKeyRef.current = { key, id: createRequestId() };
    const { id } = requestKeyRef.current;
    void run(async (signal) => {
      const saved = await reassignEvidenceRequest(access, current, input.assigneeMemberId, input.reason, id, signal);
      if (signal.aborted) return;
      requestKeyRef.current = undefined;
      syncRequest(saved);
      setAction(undefined);
      toast.done(evidenceText("evidence.evidenceRequestReassigned"));
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_request_not_open" || code === "evidence_request_covered") {
        setAction(undefined);
        void detail.refetch();
        toast.failed(closedRequestMessage(code === "evidence_request_covered"));
      } else if (handleScopeFailure(failure)) {
        return;
      } else if (code === "evidence_request_assignee_role_not_allowed") {
        setError(evidenceText("evidence.onlyAnOperatorOrAParticipantCan"));
      } else if (failure instanceof ApiError && failure.status === 404) {
        setError(evidenceText("evidence.theNewAssigneeIsUnavailable"));
      } else if (code === "request_id_reused") {
        requestKeyRef.current = undefined;
        setError(evidenceText("evidence.thisRequestConflictsWithASavedOperation"));
      } else {
        setError(evidenceText("evidence.couldNotReassignTheRequestTryAgain"));
      }
    });
  }

  function saveDueDate(current: EvidenceRequest, input: { dueOn: string; reason: string }) {
    if (mutation.current || action?.kind !== "due") return;
    const key = JSON.stringify({ due: current.id, input });
    if (requestKeyRef.current?.key !== key) requestKeyRef.current = { key, id: createRequestId() };
    const { id } = requestKeyRef.current;
    void run(async (signal) => {
      const outcome = await changeDueDates(
        access,
        [{ controlId: current.controlId, id: current.id }],
        input.dueOn,
        input.reason,
        id,
        signal,
      );
      if (signal.aborted) return;
      requestKeyRef.current = undefined;
      const refreshed = await readEvidenceRequest(access, current.controlId, current.id, signal);
      if (signal.aborted) return;
      syncRequest(refreshed);
      setAction(undefined);
      const skipped = outcome.skipped[0];
      if (skipped?.reason === "not_open") {
        toast.failed(closedRequestMessage(coveredBeforeAnswer(refreshed)));
      } else if (skipped?.reason === "unchanged") {
        toast.done(evidenceText("evidence.theRequestAlreadyHadThatDueDate"));
      } else {
        toast.done(evidenceText("evidence.dueDateChanged"));
      }
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (handleScopeFailure(failure)) return;
      if (code === "invalid_due_date") setError(evidenceText("evidence.chooseTodayOrALaterUTCDate"));
      else if (code === "request_id_reused") {
        requestKeyRef.current = undefined;
        setError(evidenceText("evidence.thisRequestConflictsWithASavedOperation"));
      } else {
        setError(evidenceText("evidence.couldNotChangeTheDueDateTry"));
      }
    });
  }

  function loadReview(source: EvidenceRequest, refreshing = false) {
    void run(async (signal) => {
      const current = await readReviewSubject(access, source, signal);
      if (signal.aborted) return;
      syncRequest(current);
      if (current.review || refreshing) {
        setAction(undefined);
        setReviewSubject(undefined);
        toast.failed(current.review
          ? evidenceText("evidence.aReviewIsAlreadyRecorded")
          : evidenceText("evidence.submissionRefreshedReviewItAgainBeforeRecording"));
      } else {
        setReviewSubject(current);
      }
    }, (failure) => {
      if (!handleScopeFailure(failure)) setError(evidenceText("evidence.couldNotLoadTheSubmittedCustodyRecord"));
    });
  }

  function startReview(current: EvidenceRequest) {
    if (!openAction({ kind: "review", source: current })) return;
    setReviewSubject(undefined);
    setReviewNeedsRefresh(false);
    loadReview(current);
  }

  function saveReview(draft: ReviewDraft) {
    const current = reviewSubject;
    if (mutation.current || action?.kind !== "review" || !current?.submission || current.review) return;
    const key = JSON.stringify({ review: draft, id: current.id, attempt: current.submission.attempt });
    if (requestKeyRef.current?.key !== key) requestKeyRef.current = { key, id: createRequestId() };
    const { id } = requestKeyRef.current;
    void run(async (signal) => {
      let saved: EvidenceRequest;
      try {
        saved = await reviewEvidenceRequest(access, current, draft, id, signal);
      } catch (failure) {
        if (signal.aborted) return;
        const code = apiErrorCode(failure);
        const stale = code === "evidence_request_already_reviewed" || code === "evidence_request_not_submitted"
          || code === "evidence_submission_changed";
        if (!stale) throw failure;
        setReviewSubject(undefined);
        setReviewNeedsRefresh(true);
        const refreshed = await readReviewSubject(access, current, signal);
        if (signal.aborted) return;
        syncRequest(refreshed);
        if (refreshed.review?.decision === "accepted" || refreshed.review?.decision === "follow_up_requested") {
          invalidateControlData(queryClient, access);
        }
        setAction(undefined);
        toast.failed(refreshed.review
          ? evidenceText("evidence.aReviewIsAlreadyRecorded")
          : evidenceText("evidence.submissionRefreshedReviewItAgainBeforeRecording"));
        return;
      }
      if (signal.aborted) return;
      if (draft.kind === "accepted" || draft.kind === "follow_up_requested") {
        invalidateControlData(queryClient, access);
      }
      requestKeyRef.current = undefined;
      syncRequest(saved);
      setReviewSubject(undefined);
      setAction(undefined);
      toast.done({
        accepted: evidenceText("evidence.evidenceAcceptanceRecorded"),
        follow_up_requested: evidenceText("evidence.followUpRequestSent"),
        returned: evidenceText("evidence.evidenceReturnedToTheAssignee"),
        rejected: evidenceText("evidence.evidenceRejected"),
      }[draft.kind]);
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_review_not_independent") {
        setError(evidenceText("evidence.youSubmittedThisEvidenceAnotherActiveOperator"));
        return;
      }
      if (handleScopeFailure(failure)) return;
      if (code === "invalid_due_date") setError(evidenceText("evidence.chooseTodayOrALaterUTCDate"));
      else if (code === "request_id_reused") {
        requestKeyRef.current = undefined;
        setError(evidenceText("evidence.thisRequestConflictsWithASavedOperation"));
      } else {
        setError(evidenceText("evidence.couldNotRecordTheReviewTryAgain"));
      }
    });
  }

  const waiting = request ? awaitsSubmission(request) : false;
  const canSubmit = Boolean(request && waiting && request.assigneeActive && request.assigneeMemberId === access.memberId);
  const canManage = Boolean(request && waiting && meets(access, MANAGE_CONTROL_REQUIRES));
  const canReview = Boolean(request && meets(access, MANAGE_CONTROL_REQUIRES) && request.submission && !request.review);
  const loadingReview = action?.kind === "review" && !reviewSubject && busy;
  const reviewLoadFailed = action?.kind === "review" && !reviewSubject && !busy && Boolean(error);
  const drawerActive = action?.kind === "submit" || (action?.kind === "review" && Boolean(reviewSubject));

  const title = request?.prompt ?? summary?.prompt ?? t("evidence.evidenceRequest");
  // The control's requirements, every code under its framework's name: the register row shows them short.
  const requirementLines = summary && (!request || summary.controlId === request.controlId)
    ? groupRequirements(summary.requirements)
    : [];
  const subtitle = request ? t("evidence.revision", { controlRevision: request.controlRevision }) : undefined;
  const hasRelated = Boolean(request?.review?.followUpRequestId || request?.followsUpOn);

  const headerMenu = canManage ? (
    <MoreMenu
      label={t("evidence.moreEvidenceRequestActions")}
      alignment="end"
      isDisabled={Boolean(action) || busy}
      items={[
        { label: t("evidence.reassign"), onClick: () => openAction({ kind: "reassign" }) },
        { label: t("evidence.changeDueDate"), onClick: () => openAction({ kind: "due" }) },
      ]}
    />
  ) : undefined;

  const footer = request ? (
    <>
      <Button label={t("evidence.openInControl")} variant="secondary" href={evidenceRequestHref(request.controlId, request.id)} />
      {canSubmit ? (
        <Button label={t("evidence.submitEvidence")} variant="primary" isDisabled={Boolean(action) || busy}
          onClick={() => openAction({ kind: "submit" })} />
      ) : canReview ? (
        <Button label={t("evidence.reviewSubmission")} variant="primary" isLoading={loadingReview} isDisabled={Boolean(action) || busy}
          onClick={() => startReview(request)} />
      ) : null}
    </>
  ) : undefined;

  return (
    <>
      <PeekPanel
        title={title}
        subtitle={subtitle}
        status={request && !unavailable ? <EvidenceRequestStatus request={request} /> : undefined}
        isOpen={isOpen && !drawerActive}
        isBusy={busy}
        wholeTimes
        focusKey={focusKey}
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        headerEndContent={headerMenu}
        footer={footer}
      >
        {reviewLoadFailed && action?.kind === "review" && (
          <PageFailure
            kind="load"
            title={error}
            onRetry={() => loadReview(action.source, reviewNeedsRefresh)}
            action={<Button label={t("evidence.cancelReview")} variant="ghost" onClick={closeAction} />}
          />
        )}
        {detail.isPending && !request ? (
          <PeekSkeleton label={t("evidence.loadingEvidenceRequest")} />
        ) : unavailable ? (
          <PeekNotFound title={t("evidence.evidenceRequestUnavailable")} description={t("evidence.thisEvidenceRequestCouldNotBeFound")} />
        ) : detail.isError && !request ? (
          <PageFailure
            kind="load"
            title={t("evidence.couldNotLoadTheEvidenceRequest")}
            description={t("evidence.tryAgain")}
            onRetry={() => void detail.refetch()}
          />
        ) : request ? (
          <>
            <PeekBlock>
              <Facts placement="peek" aria-label={t("evidence.evidenceRequestFacts")}>
                <MetadataListItem label={t("evidence.control")}>
                  <Link href={controlHref(request.controlId)} hasUnderline={false} color="primary">{request.controlTitle}</Link>
                </MetadataListItem>
                <MetadataListItem label={t("evidence.assignee")}>
                  <MemberPerson person={request.assignee} operator={request.assigneeActive} inline />
                </MetadataListItem>
                <MetadataListItem label={t("evidence.requested")}>
                  {request.requestedBy ? (
                    <Person person={request.requestedBy} secondary={<DateText value={request.requestedAt} withTime />} inline />
                  ) : (
                    <ScopeRecordTime label={t("evidence.requestedBy")} member={request.requestedByMemberId} timestamp={request.requestedAt} />
                  )}
                </MetadataListItem>
                {requirementLines.length > 0 && (
                  <MetadataListItem label={t("evidence.requirements")}>
                    <TightStack>
                      {requirementLines.map((line) => <Text key={line}>{line}</Text>)}
                    </TightStack>
                  </MetadataListItem>
                )}
                {request.period && (
                  <MetadataListItem label={t("evidence.period")}>
                    <DateText value={request.period.start} /> – <DateText value={request.period.end} />
                  </MetadataListItem>
                )}
              </Facts>
            </PeekBlock>

            {request.submission && (
              <PeekBlock title={t("evidence.submission")}>
                <TightStack>
                  <Text type="supporting" weight="semibold">{request.submission.evidence.title}</Text>
                  <SubmittedBy submission={request.submission} />
                  <ManualEvidenceDetails
                    evidence={request.submission.evidence}
                    file={request.submission.document}
                    canDownload={reachesSection(access, "evidenceDocuments")}
                    hideControlRevision
                  />
                </TightStack>
              </PeekBlock>
            )}

            {(precheck.notes.length > 0 || precheck.isFailed) && (
              <PeekBlock title={t("evidence.precheck.title")}>
                <PrecheckNotes {...precheck} />
              </PeekBlock>
            )}

            {request.review && (
              <PeekBlock title={t("evidence.internalReview")}>
                <ReviewFacts review={request.review} />
              </PeekBlock>
            )}

            {hasRelated && (
              <PeekBlock title={t("evidence.relatedRequests")}>
                <Rows aria-label={t("evidence.relatedRequests")}>
                  {request.review?.followUpRequestId && (
                    <ListRow
                      title={t("evidence.openFollowUpRequest")}
                      onActivate={() => onSelectRequest({ controlId: request.controlId, id: request.review!.followUpRequestId! })}
                    />
                  )}
                  {request.followsUpOn && (
                    <ListRow
                      title={t("evidence.openParentRequest")}
                      onActivate={() => onSelectRequest({ controlId: request.controlId, id: request.followsUpOn!.requestId })}
                    />
                  )}
                </Rows>
              </PeekBlock>
            )}

            {hasRequestHistory(request) && (
              <PeekBlock title={t("evidence.history")}>
                <RequestHistory request={request} canDownload={reachesSection(access, "evidenceDocuments")} bare />
              </PeekBlock>
            )}
          </>
        ) : null}
      </PeekPanel>

      <OverlayPresence value={canSubmit && action?.kind === "submit" && request ? request : null}>
        {(active) => (
          <ControlEvidenceSubmission
            access={access}
            request={active}
            busy={busy}
            error={error}
            onCancel={closeAction}
            onConfirm={(choice) => saveSubmission(active, choice)}
            onScopeError={handleScopeFailure}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={canManage && action?.kind === "reassign" && request ? request : null}>
        {(active) => (
          <ReassignEvidenceRequestDialog
            access={access}
            request={active}
            busy={busy}
            error={error}
            onCancel={closeAction}
            onConfirm={(input) => saveReassignment(active, input)}
            onAuthFailure={(failure) => { void handleScopeFailure(failure ?? new ControlScopeError()); }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={canManage && action?.kind === "due" && request ? request : null}>
        {(active) => (
          <DueDateDialog
            subtitle={active.controlTitle}
            count={1}
            busy={busy}
            error={error}
            onCancel={closeAction}
            onConfirm={(input) => saveDueDate(active, input)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={canReview && action?.kind === "review" && reviewSubject ? reviewSubject : null}>
        {(activeSubject) => (
          <EvidenceRequestReviewForm
            access={access}
            request={activeSubject}
            busy={busy}
            error={error}
            onCancel={closeAction}
            onConfirm={saveReview}
            onAuthFailure={(failure) => { void handleScopeFailure(failure ?? new ControlScopeError()); }}
          />
        )}
      </OverlayPresence>
    </>
  );
}
