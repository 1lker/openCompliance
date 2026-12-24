import { BackLink } from "../ui/layout/BackLink";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import DueDateDialog from "../evidence-register/DueDateDialog";
import { evidenceRegisterKeys } from "../evidence-register/queries";
import { changeDueDates } from "../evidence-register/transport";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { usePagedScopeRecords } from "../program-scope/useScopeRecords";
import type { ScopePage } from "../program-scope/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { formatDate, formatDateTime } from "../ui/format";
import {
  Actions,
  ContentStack,
  InlineFacts,
  InlineRow,
  ListRow,
  PageFailure,
  RecordPages,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import ControlEvidenceSubmission from "./ControlEvidenceSubmission";
import { EvidenceRequestStatus, RequestHistory } from "./EvidenceRequestFacts";
import EvidenceRequestForm from "./EvidenceRequestForm";
import EvidenceRequestReviewForm from "./EvidenceRequestReviewForm";
import { awaitsSubmission, closedRequestMessage, coveredBeforeAnswer, createEvidenceRequest, evidenceRequestKeys, listEvidenceRequests, readEvidenceRequest, readRelatedRequest, readReviewSubject,
  reassignEvidenceRequest, reviewEvidenceRequest, submissionIds, submitEvidenceRequest, type EvidenceChoice, type EvidenceRequest,
  type RequestDraft, type RequestRelation, type ReviewDraft, type SubmissionIds } from "./evidenceRequestTransport";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import ReassignEvidenceRequestDialog from "./ReassignEvidenceRequestDialog";
import { submissionFailure } from "./RequestSubmissionDrawer";
import { ControlScopeError, type Control } from "./transport";
import { invalidateControlData } from "./useControlRegister";
import { useActionToast } from "../ui/feedback";
import { changesControl, MANAGE_CONTROL_REQUIRES, meets, reachesSection } from "../workspace-session/capabilities";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";

type Action = { kind: "create" } | { kind: "submit" | "reassign" | "due"; id: string } | { kind: "review"; id: string; source: EvidenceRequest };
type LinkTarget = { source: EvidenceRequest; relation: RequestRelation };
type LinkedView = { target: LinkTarget } & ({ kind: "loading" | "error" } | { kind: "ready"; request: EvidenceRequest });

type RequestProps = {
  access: WorkspaceAccess;
  control: Control;
  refreshToken?: number;
  onAccessError: (failure: unknown) => boolean;
  needsReload: boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
  onEvidenceChange?: () => void;
};

export default function ControlEvidenceRequests({
  access,
  control,
  refreshToken,
  needsReload,
  onAccessError,
  onStaleControl,
  onReloadControl,
  onEvidenceChange,
}: RequestProps) {
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const queryClient = useQueryClient();
  const [action, setAction] = useState<Action>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const [stalePage, setStalePage] = useState<ScopePage<EvidenceRequest>>();
  const [reviewSubject, setReviewSubject] = useState<EvidenceRequest>();
  const [reviewNeedsRefresh, setReviewNeedsRefresh] = useState(false);
  const [linked, setLinked] = useState<LinkedView>();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);
  const submissionKeys = useRef<SubmissionIds | undefined>(undefined);
  const createButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const linkedHeading = useRef<HTMLHeadingElement>(null);
  const returnToLink = useRef<string | undefined>(undefined);
  const previousAction = useRef<Action | undefined>(undefined);

  function focusSectionHeading() {
    document.getElementById("evidence-requests-heading")?.focus();
  }

  function findRowMenuButton(requestId: string): HTMLButtonElement | null {
    const section = document.getElementById("evidence-requests-heading")?.closest("section");
    if (!section) return null;
    const href = evidenceRequestHref(control.id, requestId);
    const link = section.querySelector<HTMLElement>(`a.oc-list-row-trigger[href="${CSS.escape(href)}"]`);
    return link?.closest("li")?.querySelector<HTMLButtonElement>('button[aria-haspopup="menu"]:not([disabled])') ?? null;
  }

  const rejectScope = useCallback((failure: unknown) => {
    onAccessError(failure);
    closeAfterRefusal(failure, () => {
      mutation.current?.abort();
      mutation.current = null;
      setBusy(false);
      setAction(undefined);
      setReviewSubject(undefined);
      setLinked(undefined);
      returnToLink.current = undefined;
    });
  }, [onAccessError]);
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listEvidenceRequests(access, control.id, before, signal), [access, control.id]);
  const records = usePagedScopeRecords(read, rejectScope);
  const { load: reloadRequests } = records;
  const initialRefresh = useRef(refreshToken);
  const requiresRefresh = stalePage !== undefined && stalePage === records.page;
  const canAct = records.page !== undefined && records.status !== "loading" && !requiresRefresh;
  const linkedTarget = linked?.target;

  useEffect(() => {
    if (refreshToken !== initialRefresh.current) {
      initialRefresh.current = refreshToken;
      void reloadRequests();
    }
  }, [refreshToken, reloadRequests]);

  useLayoutEffect(() => () => mutation.current?.abort(), []);
  useLayoutEffect(() => {
    const prior = previousAction.current;
    previousAction.current = action;
    if (!action && prior) {
      return focusAfterClosingModals(() => {
        const target = prior.kind === "create"
          ? (needsReload ? reloadButton.current : createButton.current)
          : findRowMenuButton(prior.id);
        if (target && !target.disabled) return target;
        if (linkedHeading.current) return linkedHeading.current;
        return document.getElementById("evidence-requests-heading");
      });
    }
  }, [action, control.id, needsReload]);
  useLayoutEffect(() => {
    if (linkedTarget) {
      linkedHeading.current?.focus();
    } else if (returnToLink.current) {
      const target = findRowMenuButton(returnToLink.current);
      if (target) target.focus();
      else focusSectionHeading();
      returnToLink.current = undefined;
    }
  }, [control.id, linkedTarget]);

  function rememberRequest(request: EvidenceRequest, newlyCreated = false) {
    if (newlyCreated) records.add([request]);
    else if (records.page?.items.some(({ id }) => id === request.id)) records.remember(request);
    setLinked((current) => current?.kind === "ready" && current.request.id === request.id ? { ...current, request } : current);
    queryClient.setQueryData(evidenceRequestKeys.detail(access, request.controlId, request.id), request);
    void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
  }

  function open(next: Action) {
    if (!canAct || mutation.current || action) return false;
    setError("");
    toast.clearFailures();
    setAction(next);
    return true;
  }

  function close() {
    if (mutation.current) return;
    setError("");
    setAction(undefined);
    setReviewSubject(undefined);
  }

  function refreshRequests(message: string) {
    setAction(undefined);
    setLinked(undefined);
    toast.failed(message);
    setStalePage(records.page);
    void records.load();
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

  function save(draft: RequestDraft | { request: EvidenceRequest; choice: EvidenceChoice }) {
    if (!canAct || mutation.current) return;
    const submitting = "request" in draft;
    if (submitting ? action?.kind !== "submit" || action.id !== draft.request.id || !awaitsSubmission(draft.request)
      || !draft.request.assigneeActive || draft.request.assigneeMemberId !== access.memberId : action?.kind !== "create" || needsReload) return;
    const ids = submitting ? submissionIds(submissionKeys.current, draft.request, draft.choice) : undefined;
    submissionKeys.current = ids;
    const key = JSON.stringify({ revision: control.revision, draft });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const { id } = requestKey.current;
    void run(async (signal) => {
      const saved = submitting && ids ? await submitEvidenceRequest(access, draft.request, draft.choice, ids, signal)
        : !submitting ? await createEvidenceRequest(access, control, draft, id, signal) : undefined;
      if (!saved) return;
      if (signal.aborted) return;
      requestKey.current = undefined;
      submissionKeys.current = undefined;
      rememberRequest(saved, !submitting);
      setAction(undefined);
      toast.done(submitting ? t("evidenceSubmittedText") : t("evidenceRequestSent"));
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_request_assignee_required" || code === "evidence_request_already_submitted" || code === "evidence_request_covered") {
        refreshRequests(code === "evidence_request_assignee_required" ? t("onlyTheAssignedMemberCanSubmitEvidence")
          : closedRequestMessage(code === "evidence_request_covered"));
      } else if (failure instanceof ApiError && failure.status === 404) {
        refreshRequests(submitting ? t("theEvidenceRequestOrSelectedRecordIsUnavailable") : t("theControlOrAssigneeIsUnavailable"));
      } else if (records.rejectScope(failure)) {
        return;
      } else if (!submitting && code === "revision_changed") {
        onStaleControl?.();
        setAction(undefined);
      } else if (!submitting && code === "invalid_due_date") {
        setError(t("chooseTodayOrALaterUTCDate"));
      } else if (submitting && (code === "evidence_date_after_upload" || code === "evidence_date_outside_period")) {
        setError(submissionFailure(code));
      } else if (!submitting && code === "evidence_request_assignee_role_not_allowed") {
        setError(t("onlyAnOperatorOrAParticipantCanBe"));
      } else if (code === "request_id_reused") {
        requestKey.current = undefined;
        submissionKeys.current = undefined;
        setError(t("thisRequestConflictsWithASavedOperationReview"));
      } else {
        setError(submitting ? t("couldNotSubmitEvidenceTryAgain") : t("couldNotSendTheEvidenceRequestTryAgain"));
      }
    });
  }

  function loadReview(source: EvidenceRequest, refreshing = false) {
    void run(async (signal) => {
      const request = await readReviewSubject(access, source, signal);
      if (signal.aborted) return;
      rememberRequest(request);
      if (request.review || refreshing) {
        setAction(undefined);
        setReviewSubject(undefined);
        toast.failed(request.review ? t("aReviewIsAlreadyRecorded") : t("submissionRefreshedReviewItAgainBeforeRecordingA"));
      } else {
        setReviewSubject(request);
      }
    }, (failure) => {
      if (!records.rejectScope(failure)) setError(t("couldNotLoadTheSubmittedCustodyRecord"));
    });
  }

  function startReview(request: EvidenceRequest) {
    if (!open({ kind: "review", id: request.id, source: request })) return;
    setReviewSubject(undefined);
    setReviewNeedsRefresh(false);
    loadReview(request);
  }

  function saveReview(draft: ReviewDraft) {
    const request = reviewSubject;
    if (!canAct || mutation.current || action?.kind !== "review" || !request?.submission || request.review || request.id !== action.id) return;
    const key = JSON.stringify({ review: draft, id: request.id, attempt: request.submission.attempt });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const { id } = requestKey.current;
    void run(async (signal) => {
      let saved: EvidenceRequest;
      try {
        saved = await reviewEvidenceRequest(access, request, draft, id, signal);
      } catch (failure) {
        if (signal.aborted) return;
        const code = apiErrorCode(failure);
        const stale = code === "evidence_request_already_reviewed" || code === "evidence_request_not_submitted"
          || code === "evidence_submission_changed";
        const missing = failure instanceof ApiError && failure.status === 404;
        if (!stale && !missing) throw failure;
        if (stale) {
          setReviewSubject(undefined);
          setReviewNeedsRefresh(true);
        }
        const current = await readReviewSubject(access, request, signal);
        if (signal.aborted) return;
        rememberRequest(current);
        if (stale || current.review) {
          if (current.review?.decision === "accepted" || current.review?.decision === "follow_up_requested") {
            invalidateControlData(queryClient, access);
            onEvidenceChange?.();
          }
          setReviewSubject(undefined);
          setAction(undefined);
          toast.failed(current.review ? t("aReviewIsAlreadyRecorded") : t("submissionRefreshedReviewItAgainBeforeRecordingA"));
        } else {
          setError(t("theFollowUpAssigneeIsUnavailable"));
        }
        return;
      }
      if (signal.aborted) return;
      if (draft.kind === "accepted" || draft.kind === "follow_up_requested") {
        invalidateControlData(queryClient, access);
        onEvidenceChange?.();
      }
      requestKey.current = undefined;
      rememberRequest(saved);
      setReviewSubject(undefined);
      setAction(undefined);
      toast.done({ accepted: t("evidenceAcceptanceRecorded"), follow_up_requested: t("followUpRequestSent"),
        returned: t("evidenceReturnedToTheAssignee"), rejected: t("evidenceRejected") }[draft.kind]);
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_review_not_independent") {
        setError(t("youSubmittedThisEvidenceAnotherActiveOperatorMust"));
        return;
      }
      if (records.rejectScope(failure)) return;
      if (code === "invalid_due_date") setError(t("chooseTodayOrALaterUTCDate"));
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError(t("thisRequestConflictsWithASavedOperationReview"));
      } else setError(t("couldNotRecordTheReviewTryAgain"));
    });
  }

  function saveReassignment(request: EvidenceRequest, input: { assigneeMemberId: string; reason: string }) {
    if (!canAct || mutation.current || action?.kind !== "reassign" || action.id !== request.id) return;
    const key = JSON.stringify({ reassign: request.id, input });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const { id } = requestKey.current;
    void run(async (signal) => {
      const saved = await reassignEvidenceRequest(access, request, input.assigneeMemberId, input.reason, id, signal);
      if (signal.aborted) return;
      requestKey.current = undefined;
      rememberRequest(saved);
      setAction(undefined);
      toast.done(t("evidenceRequestReassigned"));
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_request_not_open" || code === "evidence_request_covered") refreshRequests(closedRequestMessage(code === "evidence_request_covered"));
      else if (records.rejectScope(failure)) return;
      else if (code === "evidence_request_assignee_role_not_allowed") setError(t("onlyAnOperatorOrAParticipantCanBe"));
      else if (failure instanceof ApiError && failure.status === 404) setError(t("theNewAssigneeIsUnavailable"));
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError(t("thisRequestConflictsWithASavedOperationReview"));
      } else setError(t("couldNotReassignTheRequestTryAgain"));
    });
  }

  function saveDueDate(request: EvidenceRequest, input: { dueOn: string; reason: string }) {
    if (!canAct || mutation.current || action?.kind !== "due" || action.id !== request.id) return;
    const key = JSON.stringify({ due: request.id, input });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const { id } = requestKey.current;
    void run(async (signal) => {
      const outcome = await changeDueDates(
        access,
        [{ controlId: request.controlId, id: request.id }],
        input.dueOn,
        input.reason,
        id,
        signal,
      );
      if (signal.aborted) return;
      requestKey.current = undefined;
      const refreshed = await readEvidenceRequest(access, request.controlId, request.id, signal);
      if (signal.aborted) return;
      rememberRequest(refreshed);
      setAction(undefined);
      const skipped = outcome.skipped[0];
      if (skipped?.reason === "not_open") {
        toast.failed(closedRequestMessage(coveredBeforeAnswer(refreshed)));
      } else if (skipped?.reason === "unchanged") {
        toast.done(t("theRequestAlreadyHadThatDueDate"));
      } else {
        toast.done(t("dueDateChanged"));
      }
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (records.rejectScope(failure)) return;
      if (code === "invalid_due_date") setError(t("chooseTodayOrALaterUTCDate"));
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError(t("thisRequestConflictsWithASavedOperationReview"));
      } else setError(t("couldNotChangeTheDueDateTryAgain"));
    });
  }

  function loadLinked(target: LinkTarget) {
    setLinked({ kind: "loading", target });
    void run(async (signal) => {
      const request = await readRelatedRequest(access, target.source, target.relation, signal);
      if (!signal.aborted) setLinked({ kind: "ready", target, request });
    }, (failure) => {
      if (!records.rejectScope(failure)) setLinked({ kind: "error", target });
    });
  }

  function openLinked(source: EvidenceRequest, relation: RequestRelation) {
    if (!canAct || action || mutation.current) return;
    if (!linked) returnToLink.current = source.id;
    loadLinked({ source, relation });
  }

  function backToRequests() {
    if (action) return;
    mutation.current?.abort();
    mutation.current = null;
    setBusy(false);
    setLinked(undefined);
  }

  function renderReviewDecision(review: NonNullable<EvidenceRequest["review"]>) {
    const reviewer = review.reviewedBy?.displayName;
    if (review.decision === "returned") return <LifecycleText kind="evidence_request" state="returned" detail={reviewer} />;
    if (review.decision === "rejected") return <LifecycleText kind="evidence_request" state="rejected" detail={reviewer} />;
    return <DispositionText disposition={review.decision} reviewer={reviewer} />;
  }

  function renderRequest(request: EvidenceRequest) {
    const isRetired = Boolean(control.retirement);
    const selected = action?.kind !== "create" && action?.id === request.id ? action : undefined;
    const waiting = awaitsSubmission(request);
    const canSubmit = !isRetired && waiting && request.assigneeActive && request.assigneeMemberId === access.memberId;
    const canReassign = !isRetired && waiting && meets(access, MANAGE_CONTROL_REQUIRES);
    const canReview = !isRetired && changesControl(access, control);
    const subject = selected?.kind === "review" && reviewSubject?.id === request.id ? reviewSubject : undefined;
    const showReviewTrigger = Boolean(canReview && request.submission && !request.review && selected?.kind !== "review");
    const reviewHeadingId = `evidence-request-review-${request.id}`;

    const menuItems: NonNullable<MoreMenuProps["items"]> = [];
    if (canSubmit) {
      menuItems.push({ label: t("submitEvidence"), onClick: () => open({ kind: "submit", id: request.id }) });
    }
    if (showReviewTrigger) {
      menuItems.push({ label: t("reviewSubmission"), onClick: () => startReview(request) });
    }
    if (canReassign) {
      menuItems.push(
        { label: t("reassign"), onClick: () => open({ kind: "reassign", id: request.id }) },
        { label: t("changeDueDate"), onClick: () => open({ kind: "due", id: request.id }) },
      );
    }
    if (request.review?.followUpRequestId) {
      menuItems.push({ label: t("openFollowUpRequest"), onClick: () => openLinked(request, "followUp") });
    }
    if (request.followsUpOn) {
      menuItems.push({ label: t("openParentRequest"), onClick: () => openLinked(request, "parent") });
    }

    const assigneeText = request.assignee
      ? t("recordAssignee", { value: personName(request.assignee) })
      : request.assigneeActive ? t("unknownMemberAssignee") : t("noLongerAnOperatorAssignee");
    const requesterText = request.requestedBy
      ? t("requestWithDate", { value: personName(request.requestedBy), second: formatDateTime(request.requestedAt) })
      : t("requested1", { value: formatDateTime(request.requestedAt) });
    const metaTitle = [
      assigneeText,
      requesterText,
      request.controlTitle !== control.title ? request.controlTitle : null,
      request.controlRevision !== control.revision ? t("revisionNumber", { value: request.controlRevision }) : null,
      request.period ? t("covers12", { value: formatDate(request.period.start), second: formatDate(request.period.end) }) : null,
      request.period?.reassignedFromMemberId
        ? t("askedOfTheControlOwnerBecauseTheNamed")
        : null,
    ].filter(Boolean).join(" · ");

    const hasPendingReviewState = Boolean(
      canReview && request.submission && !request.review && selected?.kind === "review" && !subject,
    );
    const hasHistory = Boolean(
      (request.history && request.history.length > 0)
      || (request.reassignments && request.reassignments.length > 0)
      || (request.dueDateChanges && request.dueDateChanges.length > 0),
    );
    const hasBody = Boolean(request.submission || request.review || hasHistory || hasPendingReviewState);

    return (
      <ListRow
        key={request.id}
        title={<WrittenText as="span" weight="semibold">{request.prompt}</WrittenText>}
        href={evidenceRequestHref(control.id, request.id)}
        status={<EvidenceRequestStatus request={request} />}
        meta={(
          <InlineFacts
            items={[
              <MemberPerson key="assignee" person={request.assignee} secondary={t("assignee")} operator={request.assigneeActive} inline />,
              request.requestedBy ? (
                <Person key="requester" person={request.requestedBy} secondary={t("requested1", { value: formatDateTime(request.requestedAt) })} inline />
              ) : (
                <ScopeRecordTime key="requester" label={t("requestedBy")} member={request.requestedByMemberId} timestamp={request.requestedAt} />
              ),
              request.controlTitle !== control.title && request.controlTitle,
              request.controlRevision !== control.revision && t("revisionNumber", { value: request.controlRevision }),
              request.period && (
                <>{t("covers")} <DateText value={request.period.start} /> – <DateText value={request.period.end} /></>
              ),
              request.period?.reassignedFromMemberId
                && t("askedOfTheControlOwnerBecauseTheNamed"),
            ]}
          />
        )}
        metaTitle={metaTitle}
        menu={menuItems.length > 0 ? (
          <MoreMenu
            label={t("moreActionsFor1", { value: request.prompt })}
            alignment="end"
            isDisabled={!canAct || Boolean(action) || busy}
            items={menuItems}
          />
        ) : undefined}
        body={hasBody ? (
          <ContentStack>
            {request.submission && (
              <TightStack>
                {request.submission.submittedBy ? (
                  <Person person={request.submission.submittedBy} secondary={t("submitted1", { value: formatDateTime(request.submission.submittedAt) })} inline />
                ) : (
                  <ScopeRecordTime label={t("submittedBy")} member={request.submission.submittedByMemberId} timestamp={request.submission.submittedAt} />
                )}
                <Text type="supporting" weight="semibold">{request.submission.evidence.title}</Text>
                <ManualEvidenceDetails evidence={request.submission.evidence} file={request.submission.document}
                  canDownload={reachesSection(access, "evidenceDocuments")} hideControlRevision />
              </TightStack>
            )}
            {request.review && (
              <ContentStack as="section" aria-labelledby={reviewHeadingId}>
                <TightStack>
                  <Heading level={3} accessibilityLevel={subsectionLevel} id={reviewHeadingId}>{t("internalReview")}</Heading>
                  <InlineRow>
                    {renderReviewDecision(request.review)}
                    {request.review.independent === false && <LifecycleText kind="evidence_review" state="not_independent" />}
                  </InlineRow>
                  <WrittenText as="p" color="secondary">{request.review.reason}</WrittenText>
                  {request.review.reviewedBy ? (
                    <Person person={request.review.reviewedBy} secondary={t("reviewed1", { value: formatDateTime(request.review.reviewedAt) })} inline />
                  ) : (
                    <ScopeRecordTime label={t("reviewedBy")} member={request.review.reviewedByMemberId} timestamp={request.review.reviewedAt} />
                  )}
                </TightStack>
              </ContentStack>
            )}
            <RequestHistory request={request} canDownload={reachesSection(access, "evidenceDocuments")} />
            {hasPendingReviewState && selected?.kind === "review" && (
              <TightStack>
                {busy && <RegionSkeleton label={t("loadingSubmittedEvidence")} rows={2} />}
                {!busy && error && (
                  <PageFailure
                    kind="load"
                    title={error}
                    onRetry={() => loadReview(selected.source, reviewNeedsRefresh)}
                  />
                )}
                <Actions>
                  <Button label={t("cancelReview")} variant="ghost" isDisabled={busy} onClick={close} />
                </Actions>
              </TightStack>
            )}
          </ContentStack>
        ) : undefined}
      />
    );
  }

  if (control.retirement && !linked && records.status !== "error" && (!records.page || records.page.items.length === 0)) {
    return null;
  }

  const activeRequest = action && action.kind !== "create"
    ? (linked?.kind === "ready" && linked.request.id === action.id
      ? linked.request
      : records.page?.items.find((item) => item.id === action.id))
    : undefined;
  const activeWaiting = activeRequest ? awaitsSubmission(activeRequest) : false;
  const activeCanSubmit = Boolean(!control.retirement && activeRequest && activeWaiting && activeRequest.assigneeActive && activeRequest.assigneeMemberId === access.memberId);
  const activeCanReassign = Boolean(!control.retirement && activeRequest && activeWaiting && meets(access, MANAGE_CONTROL_REQUIRES));
  const activeCanReview = Boolean(!control.retirement && activeRequest && changesControl(access, control) && activeRequest.submission && !activeRequest.review);
  const activeSubject = activeRequest && action?.kind === "review" && reviewSubject?.id === activeRequest.id ? reviewSubject : undefined;
  const onAuthFailure = (failure?: ApiError) => void records.rejectScope(failure ?? new ControlScopeError());

  return (
    <Region
      title={t("evidenceRequests")}
      level={sectionLevel}
      headingId="evidence-requests-heading"
      isFocusTarget
      actions={!control.retirement && !linked && !needsReload && action?.kind !== "create" && changesControl(access, control) ? (
        <Button ref={createButton} label={t("requestEvidence")} variant="secondary" isDisabled={!canAct || Boolean(action)}
          onClick={() => open({ kind: "create" })} />
      ) : undefined}
    >
      {!linked && needsReload && (
        <Banner status="warning" role="alert" title={t("theControlRevisionChanged")}
          description={t("reloadTheCurrentRevisionBeforeRequestingEvidence")}
          endContent={<Button ref={reloadButton} label={t("reloadControlRevision")} variant="secondary" isLoading={busy}
            isDisabled={Boolean(action)} onClick={() => void run(async (signal) => { await onReloadControl(signal); }, (failure) => {
              if (!records.rejectScope(failure)) toast.failed(t("couldNotLoadTheCurrentControlRevision"));
            })} />} />
      )}
      <OverlayPresence value={action?.kind === "create"}>
        <EvidenceRequestForm access={access} control={control} busy={busy} error={error}
          onCancel={close} onSend={save} onAuthFailure={onAuthFailure} />
      </OverlayPresence>
      <OverlayPresence value={activeCanSubmit && action?.kind === "submit" && activeRequest ? activeRequest : null}>
        {(current) => (
          <ControlEvidenceSubmission access={access} request={current} busy={busy} error={error} onCancel={close}
            onConfirm={(choice) => save({ request: current, choice })} onScopeError={rejectScope} />
        )}
      </OverlayPresence>
      <OverlayPresence value={activeCanReassign && action?.kind === "reassign" && activeRequest ? activeRequest : null}>
        {(current) => (
          <ReassignEvidenceRequestDialog access={access} request={current} busy={busy} error={error} onCancel={close}
            onConfirm={(input) => saveReassignment(current, input)} onAuthFailure={onAuthFailure} />
        )}
      </OverlayPresence>
      <OverlayPresence value={activeCanReassign && action?.kind === "due" && activeRequest ? activeRequest : null}>
        {(current) => (
          <DueDateDialog subtitle={current.controlTitle} count={1} busy={busy} error={error} onCancel={close}
            onConfirm={(input) => saveDueDate(current, input)} />
        )}
      </OverlayPresence>
      <OverlayPresence value={activeCanReview && action?.kind === "review" && activeSubject ? activeSubject : null}>
        {(current) => (
          <EvidenceRequestReviewForm access={access} request={current} busy={busy} error={error} onCancel={close}
            onConfirm={saveReview} onAuthFailure={onAuthFailure} />
        )}
      </OverlayPresence>
      {linked ? (
        <ContentStack as="section" aria-labelledby="linked-evidence-request-heading">
          <InlineRow justify="between">
            <Heading id="linked-evidence-request-heading" level={3} accessibilityLevel={subsectionLevel} ref={linkedHeading} tabIndex={-1}>{t("linkedEvidenceRequest")}</Heading>
            <BackLink label={t("backToEvidenceRequests")} variant="ghost"
              isDisabled={Boolean(action)} onClick={backToRequests} />
          </InlineRow>
          {linked.kind === "loading" && <RegionSkeleton label={t("loadingLinkedEvidenceRequest")} rows={2} />}
          {linked.kind === "error" && (
            <PageFailure
              kind="load"
              title={t("couldNotLoadTheLinkedRequest")}
              onRetry={() => loadLinked(linked.target)}
            />
          )}
          {linked.kind === "ready" && (
            <Rows aria-label={t("linkedEvidenceRequest")}>
              {renderRequest(linked.request)}
            </Rows>
          )}
        </ContentStack>
      ) : (
        <>
          {records.page?.items.length ? (
            <Rows aria-label={t("requestsForThisControl")}>
              {records.page.items.map((request) => renderRequest(request))}
            </Rows>
          ) : records.page && (
            <Text as="p" color="secondary">
              {control.retirement
                ? t("noEvidenceRequestsWereRecordedBeforeRetirement")
                : `${t("noEvidenceRequestsForThisControl")} ${t("requestEvidenceFromAnOperatorOrParticipantWith")}`}
            </Text>
          )}
          {!records.page && records.status === "loading" && <RegionSkeleton label={t("loadingEvidenceRequests")} rows={2} />}
          {records.status === "error" && (!records.page || requiresRefresh) && (
            <PageFailure kind="load" title={t("couldNotLoadEvidenceRequests")} onRetry={records.retry} />
          )}
          <RecordPages label={t("evidenceRequestPages")} page={records.pageNumber} hasMore={!requiresRefresh && records.hasMore}
            pageSize={REGISTER_PAGE_SIZE} itemCount={records.page?.items.length ?? 0}
            isDisabled={Boolean(action) || busy || !records.settled} onChange={records.goTo}
            failure={records.page && !requiresRefresh && records.status === "error"
              ? { title: t("couldNotLoadMoreEvidenceRequests"), onRetry: records.retry }
              : undefined} />
        </>
      )}
    </Region>
  );
}
