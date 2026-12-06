import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { bounded, useScopeRecords } from "../program-scope/useScopeRecords";
import type { ScopePage } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { formatDateTime } from "../ui/format";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { RowWithAction } from "../ui/RowWithAction";
import { DispositionText } from "../ui/status/DispositionText";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import ControlEvidenceSubmission from "./ControlEvidenceSubmission";
import EvidenceRequestFacts, { RequestHistory } from "./EvidenceRequestFacts";
import EvidenceRequestForm from "./EvidenceRequestForm";
import EvidenceRequestReviewForm from "./EvidenceRequestReviewForm";
import { awaitsSubmission, createEvidenceRequest, listEvidenceRequests, readEvidenceRequest, readRelatedRequest, readReviewSubject,
  reassignEvidenceRequest, reviewEvidenceRequest, submissionIds, submitEvidenceRequest, type EvidenceChoice, type EvidenceRequest,
  type RequestDraft, type RequestRelation, type ReviewDraft, type SubmissionIds } from "./evidenceRequestTransport";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import ReassignEvidenceRequestDialog from "./ReassignEvidenceRequestDialog";
import { submissionFailure } from "./RequestSubmissionDrawer";
import { ControlApiError, ControlScopeError, type Control } from "./transport";
import { useActionToast } from "../ui/feedback";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

type Action = { kind: "create" } | { kind: "submit" | "reassign"; id: string } | { kind: "review"; id: string; source: EvidenceRequest };
type LinkTarget = { source: EvidenceRequest; relation: RequestRelation };
type LinkedView = { target: LinkTarget } & ({ kind: "loading" | "error" } | { kind: "ready"; request: EvidenceRequest });

type RequestProps = {
  access: WorkspaceAccess;
  control: Control;
  onAccessError: (failure: unknown) => boolean;
} & ({
  requestId?: undefined;
  needsReload: boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
} | {
  requestId: string;
  needsReload?: undefined;
  onStaleControl?: undefined;
  onReloadControl?: undefined;
});

export default function ControlEvidenceRequests({ access, control, requestId, needsReload, onAccessError, onStaleControl, onReloadControl }: RequestProps) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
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
  const requestButtons = useRef(new Map<string, HTMLButtonElement>());
  const linkedHeading = useRef<HTMLHeadingElement>(null);
  const focusedRequest = useRef(false);
  const returnToLink = useRef<string | undefined>(undefined);
  const previousAction = useRef<Action | undefined>(undefined);

  function focusSectionHeading() {
    document.getElementById("evidence-requests-heading")?.focus();
  }

  const rejectScope = useCallback((failure: unknown) => {
    mutation.current?.abort();
    mutation.current = null;
    setBusy(false);
    setAction(undefined);
    setReviewSubject(undefined);
    setLinked(undefined);
    returnToLink.current = undefined;
    onAccessError(failure);
  }, [onAccessError]);
  const read = useCallback(async (before: string | null, signal: AbortSignal) => {
    if (!requestId) return listEvidenceRequests(access, control.id, before, signal);
    const request = await readEvidenceRequest(access, control.id, requestId, signal);
    if (request.controlRevision > control.revision || (request.controlRevision === control.revision && request.controlTitle !== control.title)) {
      throw new ControlScopeError();
    }
    return { items: [request], nextBefore: null };
  }, [access, control.id, control.revision, control.title, requestId]);
  const records = useScopeRecords(read, rejectScope);
  const requiresRefresh = stalePage !== undefined && stalePage === records.page;
  const canAct = records.page !== undefined && records.status !== "loading" && !requiresRefresh;
  const cursor = records.page?.nextBefore ?? null;
  const linkedTarget = linked?.target;

  useLayoutEffect(() => () => mutation.current?.abort(), []);
  useLayoutEffect(() => {
    if (requestId && records.status === "ready" && !focusedRequest.current) {
      focusedRequest.current = true;
      focusSectionHeading();
    }
  }, [requestId, records.status]);
  useLayoutEffect(() => {
    if (!action && previousAction.current) {
      const prior = previousAction.current;
      const target = prior.kind === "create" ? (needsReload ? reloadButton.current : createButton.current)
        : requestButtons.current.get(`${prior.kind}:${prior.id}`);
      if (target && !target.disabled) target.focus();
      else if (linkedHeading.current) linkedHeading.current.focus();
      else focusSectionHeading();
    }
    previousAction.current = action;
  }, [action, needsReload]);
  useLayoutEffect(() => {
    if (linkedTarget) {
      linkedHeading.current?.focus();
    } else if (returnToLink.current) {
      const target = requestButtons.current.get(returnToLink.current);
      if (target) target.focus();
      else focusSectionHeading();
      returnToLink.current = undefined;
    }
  }, [linkedTarget]);

  function rememberRequest(request: EvidenceRequest, newlyCreated = false) {
    if (newlyCreated || records.page?.items.some(({ id }) => id === request.id)) records.remember(request);
    setLinked((current) => current?.kind === "ready" && current.request.id === request.id ? { ...current, request } : current);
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
      await operation(bounded(controller.signal));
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
      || !draft.request.assigneeActive || draft.request.assigneeMemberId !== access.memberId : action?.kind !== "create" || needsReload || requestId) return;
    const ids = submitting ? submissionIds(submissionKeys.current, draft.request, draft.choice) : undefined;
    submissionKeys.current = ids;
    const key = JSON.stringify({ revision: control.revision, draft });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: crypto.randomUUID() };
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
      toast.done(submitting ? "Evidence submitted." : "Evidence request sent.");
    }, (failure) => {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "evidence_request_assignee_required" || code === "evidence_request_already_submitted") {
        refreshRequests(code === "evidence_request_already_submitted" ? "Evidence is already submitted."
          : "Only the assigned operator can submit evidence.");
      } else if (failure instanceof ApiError && failure.status === 404) {
        refreshRequests(submitting ? "The evidence request or selected record is unavailable." : "The control or assignee is unavailable.");
      } else if (records.rejectScope(failure)) {
        return;
      } else if (!submitting && code === "revision_changed") {
        onStaleControl?.();
        setAction(undefined);
      } else if (!submitting && code === "invalid_due_date") {
        setError("Choose today or a later UTC date.");
      } else if (submitting && (code === "evidence_date_after_upload" || code === "evidence_date_outside_period")) {
        setError(submissionFailure(code));
      } else if (!submitting && code === "evidence_request_assignee_role_not_allowed") {
        setError("Only an operator or a participant can be asked for evidence.");
      } else if (code === "request_id_reused") {
        requestKey.current = undefined;
        submissionKeys.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else {
        setError(submitting ? "Could not submit evidence. Try again." : "Could not send the evidence request. Try again.");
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
        toast.failed(request.review ? "A review is already recorded." : "Submission refreshed. Review it again before recording a decision.");
      } else {
        setReviewSubject(request);
      }
    }, (failure) => {
      if (!records.rejectScope(failure)) setError("Could not load the submitted custody record.");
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
    if (requestKey.current?.key !== key) requestKey.current = { key, id: crypto.randomUUID() };
    const { id } = requestKey.current;
    void run(async (signal) => {
      let saved: EvidenceRequest;
      try {
        saved = await reviewEvidenceRequest(access, request, draft, id, signal);
      } catch (failure) {
        if (signal.aborted) return;
        const code = failure instanceof ControlApiError ? failure.code : undefined;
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
          setReviewSubject(undefined);
          setAction(undefined);
          toast.failed(current.review ? "A review is already recorded." : "Submission refreshed. Review it again before recording a decision.");
        } else {
          setError("The follow-up assignee is unavailable.");
        }
        return;
      }
      if (signal.aborted) return;
      requestKey.current = undefined;
      rememberRequest(saved);
      setReviewSubject(undefined);
      setAction(undefined);
      toast.done({ accepted: "Evidence acceptance recorded.", follow_up_requested: "Follow-up request sent.",
        returned: "Evidence returned to the assignee.", rejected: "Evidence rejected." }[draft.kind]);
    }, (failure) => {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "evidence_review_not_independent") {
        setError("You submitted this evidence. Another active operator must review it.");
        return;
      }
      if (records.rejectScope(failure)) return;
      if (code === "invalid_due_date") setError("Choose today or a later UTC date.");
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else setError("Could not record the review. Try again.");
    });
  }

  function saveReassignment(request: EvidenceRequest, input: { assigneeMemberId: string; reason: string }) {
    if (!canAct || mutation.current || action?.kind !== "reassign" || action.id !== request.id) return;
    const key = JSON.stringify({ reassign: request.id, input });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: crypto.randomUUID() };
    const { id } = requestKey.current;
    void run(async (signal) => {
      const saved = await reassignEvidenceRequest(access, request, input.assigneeMemberId, input.reason, id, signal);
      if (signal.aborted) return;
      requestKey.current = undefined;
      rememberRequest(saved);
      setAction(undefined);
      toast.done("Evidence request reassigned.");
    }, (failure) => {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "evidence_request_not_open") refreshRequests("Evidence is already submitted.");
      else if (records.rejectScope(failure)) return;
      else if (code === "evidence_request_assignee_role_not_allowed") setError("Only an operator or a participant can be asked for evidence.");
      else if (failure instanceof ApiError && failure.status === 404) setError("The new assignee is unavailable.");
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else setError("Could not reassign the request. Try again.");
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
    if (!linked) returnToLink.current = `${relation}:${source.id}`;
    loadLinked({ source, relation });
  }

  function backToRequests() {
    if (action) return;
    mutation.current?.abort();
    mutation.current = null;
    setBusy(false);
    setLinked(undefined);
  }

  function buttonRef(key: string) {
    return (element: HTMLButtonElement | null) => {
      if (element) requestButtons.current.set(key, element);
      else requestButtons.current.delete(key);
    };
  }

  function renderReviewDecision(review: NonNullable<EvidenceRequest["review"]>) {
    const reviewer = review.reviewedBy?.displayName;
    if (review.decision === "returned") return <LifecycleText kind="evidence_request" state="returned" detail={reviewer} />;
    if (review.decision === "rejected") return <LifecycleText kind="evidence_request" state="rejected" detail={reviewer} />;
    return <DispositionText disposition={review.decision} reviewer={reviewer} />;
  }

  function renderRequest(request: EvidenceRequest) {
    const selected = action?.kind !== "create" && action?.id === request.id ? action : undefined;
    const waiting = awaitsSubmission(request);
    const canSubmit = waiting && request.assigneeActive && request.assigneeMemberId === access.memberId;
    const canReassign = waiting && access.role === "operator";
    const subject = selected?.kind === "review" && reviewSubject?.id === request.id ? reviewSubject : undefined;
    const caption = `evidence-request-${request.id}`;
    const onAuthFailure = (failure?: ApiError) => void records.rejectScope(failure ?? new ControlScopeError());
    const showReviewTrigger = Boolean(request.submission && !request.review && selected?.kind !== "review");

    if (requestId) {
      return (
        <VStack gap={2} hAlign="start">
          <WrittenText id={caption} as="p" weight="semibold">{request.prompt}</WrittenText>
          <EvidenceRequestFacts request={request} hideSubmission={false} canDownload={access.role === "operator"} />
          {(canSubmit || canReassign) && (
            <HStack gap={2} wrap="wrap">
              {canSubmit && <Button label="Submit evidence" variant="ghost" aria-describedby={caption} ref={buttonRef(`submit:${request.id}`)}
                isDisabled={!canAct || Boolean(action) || busy} onClick={() => open({ kind: "submit", id: request.id })} />}
              {canReassign && <Button label="Reassign" variant="ghost" aria-describedby={caption} ref={buttonRef(`reassign:${request.id}`)}
                isDisabled={!canAct || Boolean(action) || busy} onClick={() => open({ kind: "reassign", id: request.id })} />}
            </HStack>
          )}
          {canSubmit && selected?.kind === "submit" && (
            <ControlEvidenceSubmission access={access} request={request} busy={busy} error={error} onCancel={close}
              onConfirm={(choice) => save({ request, choice })} onScopeError={rejectScope} />
          )}
          {canReassign && selected?.kind === "reassign" && (
            <ReassignEvidenceRequestDialog access={access} request={request} busy={busy} error={error} onCancel={close}
              onConfirm={(input) => saveReassignment(request, input)} onAuthFailure={onAuthFailure} />
          )}
          {request.submission && !request.review && (selected?.kind === "review" ? (
            subject ? (
              <EvidenceRequestReviewForm access={access} request={subject} busy={busy} error={error} onCancel={close}
                onConfirm={saveReview} onAuthFailure={onAuthFailure} />
            ) : (
              <VStack gap={2}>
                {busy && <Spinner label="Loading submitted evidence" />}
                {!busy && error && <Banner status="error" role="alert" title={error}
                  endContent={<Button label="Retry" variant="secondary" onClick={() => loadReview(selected.source, reviewNeedsRefresh)} />} />}
                <Button label="Cancel review" variant="ghost" isDisabled={busy} onClick={close} />
              </VStack>
            )
          ) : (
            <Button label="Review submission" variant="ghost" aria-describedby={caption} ref={buttonRef(`review:${request.id}`)}
              isDisabled={!canAct || Boolean(action) || busy} onClick={() => startReview(request)} />
          ))}
          {(request.review?.followUpRequestId || request.followsUpOn) && (
            <HStack gap={2} wrap="wrap">
              {request.review?.followUpRequestId && <Button label="Open follow-up request" aria-describedby={caption}
                ref={buttonRef(`followUp:${request.id}`)} variant="ghost" isDisabled={!canAct || Boolean(action) || busy}
                onClick={() => openLinked(request, "followUp")} />}
              {request.followsUpOn && <Button label="Open parent request" aria-describedby={caption}
                ref={buttonRef(`parent:${request.id}`)} variant="ghost" isDisabled={!canAct || Boolean(action) || busy}
                onClick={() => openLinked(request, "parent")} />}
            </HStack>
          )}
        </VStack>
      );
    }

    const hasActions = canSubmit || canReassign || showReviewTrigger
      || Boolean(request.review?.followUpRequestId || request.followsUpOn);
    const reviewHeadingId = `evidence-request-review-${request.id}`;

    return (
      <VStack gap={2}>
        <RowWithAction
          summary={(
            <VStack gap={1}>
              <HStack gap={2} wrap="wrap" vAlign="center">
                <WrittenText id={caption} as="span" weight="semibold">{request.prompt}</WrittenText>
                {request.status === "submitted"
                  ? <LifecycleText kind="evidence_request" state="submitted" detail={<>due <DateText value={request.dueOn} /></>} />
                  : <DueText date={request.dueOn} state={request.overdue ? "overdue" : "due_soon"} />}
                {request.status === "returned" && <LifecycleText kind="evidence_request" state="returned" />}
                {waiting && !request.assigneeActive && <LifecycleText kind="evidence_request" state="assignee_inactive" />}
              </HStack>
              <HStack gap={1.5} wrap="wrap" vAlign="center">
                <MemberPerson person={request.assignee} secondary="Assignee" operator={request.assigneeActive} inline />
                <Text as="span" type="supporting" color="secondary" aria-hidden>·</Text>
                {request.requestedBy ? (
                  <Person person={request.requestedBy} secondary={`Requested ${formatDateTime(request.requestedAt)}`} inline />
                ) : (
                  <ScopeRecordTime label="Requested by" member={request.requestedByMemberId} timestamp={request.requestedAt} />
                )}
              </HStack>
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact>{request.controlTitle} · Revision {request.controlRevision}</Fact>
                {request.period && (
                  <Fact>
                    Covers <DateText value={request.period.start} /> – <DateText value={request.period.end} />
                    {request.period.reassignedFromMemberId && " · Asked of the control owner because the named assignee is no longer an active operator"}
                  </Fact>
                )}
              </Text>
            </VStack>
          )}
          action={hasActions ? (
            <HStack gap={1} wrap="wrap">
              {canSubmit && <Button label="Submit evidence" variant="ghost" aria-describedby={caption} ref={buttonRef(`submit:${request.id}`)}
                isDisabled={!canAct || Boolean(action) || busy} onClick={() => open({ kind: "submit", id: request.id })} />}
              {showReviewTrigger && <Button label="Review submission" variant="ghost" aria-describedby={caption} ref={buttonRef(`review:${request.id}`)}
                isDisabled={!canAct || Boolean(action) || busy} onClick={() => startReview(request)} />}
              {canReassign && <Button label="Reassign" variant="ghost" aria-describedby={caption} ref={buttonRef(`reassign:${request.id}`)}
                isDisabled={!canAct || Boolean(action) || busy} onClick={() => open({ kind: "reassign", id: request.id })} />}
              {request.review?.followUpRequestId && <Button label="Open follow-up request" aria-describedby={caption}
                ref={buttonRef(`followUp:${request.id}`)} variant="ghost" isDisabled={!canAct || Boolean(action) || busy}
                onClick={() => openLinked(request, "followUp")} />}
              {request.followsUpOn && <Button label="Open parent request" aria-describedby={caption}
                ref={buttonRef(`parent:${request.id}`)} variant="ghost" isDisabled={!canAct || Boolean(action) || busy}
                onClick={() => openLinked(request, "parent")} />}
            </HStack>
          ) : undefined}
        />
        {request.submission && (
          <VStack gap={1}>
            {request.submission.submittedBy ? (
              <Person person={request.submission.submittedBy} secondary={`Submitted ${formatDateTime(request.submission.submittedAt)}`} inline />
            ) : (
              <ScopeRecordTime label="Submitted by" member={request.submission.submittedByMemberId} timestamp={request.submission.submittedAt} />
            )}
            <Text type="supporting" weight="semibold">{request.submission.evidence.title}</Text>
            <ManualEvidenceDetails evidence={request.submission.evidence} file={request.submission.document}
              canDownload={access.role === "operator"} />
          </VStack>
        )}
        {request.review && (
          <VStack as="section" aria-labelledby={reviewHeadingId} gap={1}>
            <Heading level={subsectionLevel} id={reviewHeadingId}>Internal review</Heading>
            <HStack gap={2} vAlign="center" wrap="wrap">
              {renderReviewDecision(request.review)}
              {request.review.independent === false && <LifecycleText kind="evidence_review" state="not_independent" />}
            </HStack>
            <WrittenText as="p" type="supporting">{request.review.reason}</WrittenText>
            {request.review.reviewedBy ? (
              <Person person={request.review.reviewedBy} secondary={`Reviewed ${formatDateTime(request.review.reviewedAt)}`} inline />
            ) : (
              <ScopeRecordTime label="Reviewed by" member={request.review.reviewedByMemberId} timestamp={request.review.reviewedAt} />
            )}
          </VStack>
        )}
        <RequestHistory request={request} canDownload={access.role === "operator"} />
        {canSubmit && selected?.kind === "submit" && (
          <ControlEvidenceSubmission access={access} request={request} busy={busy} error={error} onCancel={close}
            onConfirm={(choice) => save({ request, choice })} onScopeError={rejectScope} />
        )}
        {canReassign && selected?.kind === "reassign" && (
          <ReassignEvidenceRequestDialog access={access} request={request} busy={busy} error={error} onCancel={close}
            onConfirm={(input) => saveReassignment(request, input)} onAuthFailure={onAuthFailure} />
        )}
        {request.submission && !request.review && selected?.kind === "review" && (
          subject ? (
            <EvidenceRequestReviewForm access={access} request={subject} busy={busy} error={error} onCancel={close}
              onConfirm={saveReview} onAuthFailure={onAuthFailure} />
          ) : (
            <VStack gap={2} hAlign="start">
              {busy && <Spinner label="Loading submitted evidence" />}
              {!busy && error && <Banner status="error" role="alert" title={error}
                endContent={<Button label="Retry" variant="secondary" onClick={() => loadReview(selected.source, reviewNeedsRefresh)} />} />}
              <Button label="Cancel review" variant="ghost" isDisabled={busy} onClick={close} />
            </VStack>
          )
        )}
      </VStack>
    );
  }

  return (
    <Region
      title={requestId ? "Evidence request" : "Evidence requests"}
      level={requestId ? 2 : sectionLevel}
      headingId="evidence-requests-heading"
      isFocusTarget
      actions={!requestId && !linked && !needsReload && action?.kind !== "create" && meets(access, MANAGE_CONTROL_REQUIRES) ? (
        <Button ref={createButton} label="Request evidence" variant="secondary" isDisabled={!canAct || Boolean(action)}
          onClick={() => open({ kind: "create" })} />
      ) : undefined}
    >
      {requestId && records.page && <Text as="p" type="supporting">Current control · {control.title} · Revision {control.revision}</Text>}
      {requestId && records.status === "unavailable" && <Banner role="alert" status="warning" title="Evidence request unavailable." />}
      {!linked && needsReload && onReloadControl && (
        <Banner status="warning" role="alert" title="The control revision changed."
          description="Reload the current revision before requesting evidence."
          endContent={<Button ref={reloadButton} label="Reload control revision" variant="secondary" isLoading={busy}
            isDisabled={Boolean(action)} onClick={() => void run(async (signal) => { await onReloadControl(signal); }, (failure) => {
              if (!records.rejectScope(failure)) toast.failed("Could not load the current control revision.");
            })} />} />
      )}
      {action?.kind === "create" && (
        <EvidenceRequestForm access={access} control={control} busy={busy} error={error}
          onCancel={close} onSend={save} onAuthFailure={(failure) => void records.rejectScope(failure ?? new ControlScopeError())} />
      )}
      {linked ? (
        <VStack as="section" aria-labelledby="linked-evidence-request-heading" gap={3}>
          <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
            <Heading id="linked-evidence-request-heading" level={requestId ? 4 : subsectionLevel} ref={linkedHeading} tabIndex={-1}>Linked evidence request</Heading>
            <Button label={requestId ? "Back to evidence request" : "Back to evidence requests"} variant="ghost"
              isDisabled={Boolean(action)} onClick={backToRequests} />
          </HStack>
          {linked.kind === "loading" && <Spinner label="Loading linked evidence request" />}
          {linked.kind === "error" && <Banner status="error" role="alert" title="Could not load the linked request."
            endContent={<Button label="Retry" variant="secondary" onClick={() => loadLinked(linked.target)} />} />}
          {linked.kind === "ready" && renderRequest(linked.request)}
        </VStack>
      ) : (
        <>
          {records.page?.items.length ? (
            <Panel as="ul" layout="rows" aria-label="Requests for this control">
              {records.page.items.map((request) => (
                <li key={request.id}>
                  {renderRequest(request)}
                </li>
              ))}
            </Panel>
          ) : records.page && (
            <EmptyState
              isCompact
              headingLevel={subsectionLevel}
              title="No evidence requests for this control."
              description="Request evidence from an operator or participant with a due date."
            />
          )}
          <ScopePageActions label="evidence requests" status={records.status} hasOlder={!requiresRefresh && cursor !== null}
            disabled={Boolean(action) || busy} load={() => void records.load(requiresRefresh ? null : cursor)} />
        </>
      )}
    </Region>
  );
}
