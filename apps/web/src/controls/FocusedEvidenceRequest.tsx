import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import RecordComments from "../comments/RecordComments";
import DueDateDialog from "../evidence-register/DueDateDialog";
import { evidenceRegisterKeys } from "../evidence-register/queries";
import { changeDueDates } from "../evidence-register/transport";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { workspaceHref } from "../routes/paths";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Facts, ListRow, Page, PageFailure, PageHeaderMenu, Region, Rows, TightStack } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import ControlEvidenceSubmission from "./ControlEvidenceSubmission";
import { EvidenceRequestStatus, RequestHistory, ReviewFacts, SubmittedBy } from "./EvidenceRequestFacts";
import EvidenceRequestReviewForm from "./EvidenceRequestReviewForm";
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
} from "./evidenceRequestTransport";
import type { FocusedEvidenceRequestTarget } from "./FocusedControl";
import { controlHref } from "./links";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import ReassignEvidenceRequestDialog from "./ReassignEvidenceRequestDialog";
import { submissionFailure } from "./RequestSubmissionDrawer";
import { ControlScopeError, listControlRevisions, type Control } from "./transport";
import { invalidateControlData } from "./useControlRegister";
import { changesControl, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";

type Loaded = { control: Control; request: EvidenceRequest };
type Action = { kind: "submit" } | { kind: "reassign" } | { kind: "due" } | { kind: "review"; source: EvidenceRequest };

function validateControlRevisions(revisions: Control[], nextBefore: string | null): Control {
  const latest = revisions[0];
  if (
    !latest
    || revisions.length > REGISTER_PAGE_SIZE
    || revisions.some((revision, index) => index > 0 && revision.revision >= revisions[index - 1]!.revision)
    || (nextBefore !== null && nextBefore !== String(revisions.at(-1)?.revision))
  ) {
    throw new ControlScopeError();
  }
  return latest;
}

/** The request's header facts strip (DESIGN.md pattern 1): at most five facts, stacked on narrow screens. */
function RequestFacts({ control, request }: { control: Control; request: EvidenceRequest }) {
  const controlChanged = control.revision !== request.controlRevision || control.title !== request.controlTitle;
  return (
    <Facts aria-label="Evidence request facts">
      <MetadataListItem label="Status">
        <EvidenceRequestStatus request={request} />
      </MetadataListItem>
      <MetadataListItem label="Control">
        <TightStack>
          {controlChanged ? (
            <Text>{request.controlTitle}</Text>
          ) : (
            <Link href={controlHref(control.id)} hasUnderline={false} color="primary">{request.controlTitle}</Link>
          )}
          <Text type="supporting" color="secondary">Revision {request.controlRevision}</Text>
          {controlChanged && (
            <TightStack>
              <Text type="supporting" color="secondary">
                Current control:{" "}
                <Link href={controlHref(control.id)} hasUnderline={false} color="primary">{control.title}</Link>
              </Text>
              <Text type="supporting" color="secondary">Revision {control.revision}</Text>
            </TightStack>
          )}
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label="Assignee">
        <MemberPerson person={request.assignee} operator={request.assigneeActive} inline />
      </MetadataListItem>
      <MetadataListItem label="Requested">
        {request.requestedBy ? (
          <Person person={request.requestedBy} secondary={<DateText value={request.requestedAt} withTime />} inline />
        ) : (
          <ScopeRecordTime label="Requested by" member={request.requestedByMemberId} timestamp={request.requestedAt} />
        )}
      </MetadataListItem>
      {request.period && (
        <MetadataListItem label="Period">
          <TightStack>
            <Text><DateText value={request.period.start} /> – <DateText value={request.period.end} /></Text>
            {request.period.reassignedFromMemberId && (
              <Text color="secondary">
                Asked of the control owner because the named assignee is no longer an active operator.
              </Text>
            )}
          </TightStack>
        </MetadataListItem>
      )}
    </Facts>
  );
}

/** DESIGN.md pattern 1 (record detail): one evidence request with its facts strip, header actions, submission, review and history. */
export default function FocusedEvidenceRequest({ access, focus, onAccessChange }: {
  access: WorkspaceAccess;
  focus: FocusedEvidenceRequestTarget | null;
  onAccessChange: (failure?: ApiError) => void;
}) {
  const [record, setRecord] = useState<Loaded>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "not_found" | "unavailable">("loading");
  const [attempt, setAttempt] = useState(0);
  const [action, setAction] = useState<Action>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [reviewSubject, setReviewSubject] = useState<EvidenceRequest>();
  const [reviewNeedsRefresh, setReviewNeedsRefresh] = useState(false);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const heading = useRef<HTMLHeadingElement>(null);
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);
  const submissionKeys = useRef<SubmissionIds | undefined>(undefined);
  const initialFocused = useRef(false);
  /** Moves focus to the title after a save once the modal drawer or dialog has closed and the page is no longer inert. */
  const pendingHeadingFocus = useRef(false);

  const controlId = focus?.controlId;
  const requestId = focus?.requestId;
  const ready = focus !== null && status === "ready" && record !== undefined;

  useOwnPageHeader(ready);
  const missing = !focus || status === "not_found";
  useRecordTitle(missing ? "Evidence request not found" : ready ? record.control.title : undefined);

  /** Withdraws the page on auth or scope loss; reads also pass 404 (and 400 on initial load) when the control or request itself is unavailable. */
  const rejectScope = useCallback((failure: unknown, unavailableStatuses: readonly number[] = []) => {
    const isAuthFailure = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
    const isUnavailable = failure instanceof ControlScopeError
      || isAuthFailure
      || (failure instanceof ApiError && unavailableStatuses.includes(failure.status));
    if (!isUnavailable) return false;
    mutation.current?.abort();
    mutation.current = null;
    setBusy(false);
    setAction(undefined);
    setReviewSubject(undefined);
    setRecord(undefined);
    setStatus(failure instanceof ApiError && (failure.status === 400 || failure.status === 404) ? "not_found" : "unavailable");
    if (isAuthFailure) onAccessChange(failure);
    return true;
  }, [onAccessChange]);
  const rejectReadScope = useCallback((failure: unknown) => rejectScope(failure, [404]), [rejectScope]);

  useLayoutEffect(() => () => mutation.current?.abort(), []);

  useLayoutEffect(() => {
    if (!controlId || !requestId) {
      setRecord(undefined);
      setStatus("not_found");
      return;
    }
    const controller = new AbortController();
    const signal = controller.signal;
    initialFocused.current = false;
    setStatus("loading");
    setRecord(undefined);
    setAction(undefined);
    setReviewSubject(undefined);
    setError("");

    void (async () => {
      const { revisions, nextBefore } = await listControlRevisions(access, controlId, null, withRequestTimeout(signal));
      if (signal.aborted) return;
      const latest = validateControlRevisions(revisions, nextBefore);
      const request = await readEvidenceRequest(access, latest.id, requestId, withRequestTimeout(signal));
      if (signal.aborted) return;
      if (
        request.controlRevision > latest.revision
        || (request.controlRevision === latest.revision && request.controlTitle !== latest.title)
      ) {
        throw new ControlScopeError();
      }
      setRecord({ control: latest, request });
      setStatus("ready");
    })().catch((failure: unknown) => {
      if (signal.aborted) return;
      if (rejectScope(failure, [400, 404])) return;
      setRecord(undefined);
      setStatus("error");
    });

    return () => controller.abort();
  }, [access, controlId, requestId, attempt, rejectScope]);

  useLayoutEffect(() => {
    if (ready && !initialFocused.current) {
      initialFocused.current = true;
      heading.current?.focus();
    }
  }, [ready]);

  useLayoutEffect(() => {
    if (pendingHeadingFocus.current && !action && heading.current) {
      pendingHeadingFocus.current = false;
      return focusAfterClosingModals(() => heading.current);
    }
  }, [action, record]);

  function open(next: Action) {
    if (!ready || mutation.current || action) return false;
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

  function syncRequest(saved: EvidenceRequest) {
    setRecord((current) => current && { ...current, request: saved });
    queryClient.setQueryData(evidenceRequestKeys.detail(access, saved.controlId, saved.id), saved);
    void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
  }

  function refreshRequest(message: string) {
    setAction(undefined);
    setReviewSubject(undefined);
    toast.failed(message);
    setAttempt((current) => current + 1);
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

  function saveSubmission(request: EvidenceRequest, choice: EvidenceChoice) {
    if (!ready || mutation.current || action?.kind !== "submit" || !awaitsSubmission(request)
      || !request.assigneeActive || request.assigneeMemberId !== access.memberId) return;
    const ids = submissionIds(submissionKeys.current, request, choice);
    submissionKeys.current = ids;
    void run(async (signal) => {
      let saved: EvidenceRequest;
      try {
        saved = await submitEvidenceRequest(access, request, choice, ids, signal);
      } catch (failure) {
        if (signal.aborted) return;
        if (!(failure instanceof ApiError && failure.status === 404)) throw failure;
        let current: EvidenceRequest;
        try {
          current = await readEvidenceRequest(access, request.controlId, request.id, signal);
        } catch (readFailure) {
          if (signal.aborted) return;
          if (rejectReadScope(readFailure)) return;
          throw readFailure;
        }
        if (signal.aborted) return;
        syncRequest(current);
        setAction(undefined);
        toast.failed(awaitsSubmission(current)
          ? "The evidence request or selected record is unavailable."
          : closedRequestMessage(coveredBeforeAnswer(current)));
        return;
      }
      if (signal.aborted) return;
      submissionKeys.current = undefined;
      syncRequest(saved);
      pendingHeadingFocus.current = true;
      setAction(undefined);
      toast.done("Evidence submitted.");
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_request_assignee_required" || code === "evidence_request_already_submitted" || code === "evidence_request_covered") {
        refreshRequest(code === "evidence_request_assignee_required" ? "Only the assigned member can submit evidence."
          : closedRequestMessage(code === "evidence_request_covered"));
      } else if (rejectScope(failure)) {
        return;
      } else if (code === "evidence_date_after_upload" || code === "evidence_date_outside_period") {
        setError(submissionFailure(code));
      } else if (code === "request_id_reused") {
        submissionKeys.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else {
        setError("Could not submit evidence. Try again.");
      }
    });
  }

  function saveReassignment(request: EvidenceRequest, input: { assigneeMemberId: string; reason: string }) {
    if (!ready || mutation.current || action?.kind !== "reassign") return;
    const key = JSON.stringify({ reassign: request.id, input });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const { id } = requestKey.current;
    void run(async (signal) => {
      let saved: EvidenceRequest;
      try {
        saved = await reassignEvidenceRequest(access, request, input.assigneeMemberId, input.reason, id, signal);
      } catch (failure) {
        if (signal.aborted) return;
        if (!(failure instanceof ApiError && failure.status === 404)) throw failure;
        let current: EvidenceRequest;
        try {
          current = await readEvidenceRequest(access, request.controlId, request.id, signal);
        } catch (readFailure) {
          if (signal.aborted) return;
          if (rejectReadScope(readFailure)) return;
          throw readFailure;
        }
        if (signal.aborted) return;
        syncRequest(current);
        if (!awaitsSubmission(current)) {
          setAction(undefined);
          toast.failed(closedRequestMessage(coveredBeforeAnswer(current)));
        } else {
          setError("The new assignee is unavailable.");
        }
        return;
      }
      if (signal.aborted) return;
      requestKey.current = undefined;
      syncRequest(saved);
      pendingHeadingFocus.current = true;
      setAction(undefined);
      toast.done("Evidence request reassigned.");
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_request_not_open" || code === "evidence_request_covered") refreshRequest(closedRequestMessage(code === "evidence_request_covered"));
      else if (rejectScope(failure)) return;
      else if (code === "evidence_request_assignee_role_not_allowed") setError("Only an operator or a participant can be asked for evidence.");
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else setError("Could not reassign the request. Try again.");
    });
  }

  function saveDueDate(request: EvidenceRequest, input: { dueOn: string; reason: string }) {
    if (!ready || mutation.current || action?.kind !== "due") return;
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
      syncRequest(refreshed);
      pendingHeadingFocus.current = true;
      setAction(undefined);
      const skipped = outcome.skipped[0];
      if (skipped?.reason === "not_open") {
        toast.failed(closedRequestMessage(coveredBeforeAnswer(refreshed)));
      } else if (skipped?.reason === "unchanged") {
        toast.done("The request already had that due date.");
      } else {
        toast.done("Due date changed.");
      }
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (rejectReadScope(failure)) return;
      if (code === "invalid_due_date") setError("Choose today or a later UTC date.");
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else setError("Could not change the due date. Try again.");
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
        toast.failed(current.review ? "A review is already recorded." : "Submission refreshed. Review it again before recording a decision.");
      } else {
        setReviewSubject(current);
      }
    }, (failure) => {
      if (!rejectReadScope(failure)) setError("Could not load the submitted custody record.");
    });
  }

  function startReview(request: EvidenceRequest) {
    if (!open({ kind: "review", source: request })) return;
    setReviewSubject(undefined);
    setReviewNeedsRefresh(false);
    loadReview(request);
  }

  function saveReview(draft: ReviewDraft) {
    const request = reviewSubject;
    if (!ready || mutation.current || action?.kind !== "review" || !request?.submission || request.review) return;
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
        let current: EvidenceRequest;
        try {
          current = await readReviewSubject(access, request, signal);
        } catch (readFailure) {
          if (signal.aborted) return;
          if (rejectReadScope(readFailure)) return;
          throw readFailure;
        }
        if (signal.aborted) return;
        syncRequest(current);
        if (stale || current.review) {
          if (current.review?.decision === "accepted" || current.review?.decision === "follow_up_requested") {
            invalidateControlData(queryClient, access);
          }
          setReviewSubject(undefined);
          setAction(undefined);
          toast.failed(current.review ? "A review is already recorded." : "Submission refreshed. Review it again before recording a decision.");
        } else {
          setError(draft.kind === "follow_up_requested" ? "The follow-up assignee is unavailable." : "Could not record the review. Try again.");
        }
        return;
      }
      if (signal.aborted) return;
      if (draft.kind === "accepted" || draft.kind === "follow_up_requested") {
        invalidateControlData(queryClient, access);
      }
      requestKey.current = undefined;
      syncRequest(saved);
      setReviewSubject(undefined);
      pendingHeadingFocus.current = true;
      setAction(undefined);
      toast.done({
        accepted: "Evidence acceptance recorded.",
        follow_up_requested: "Follow-up request sent.",
        returned: "Evidence returned to the assignee.",
        rejected: "Evidence rejected.",
      }[draft.kind]);
    }, (failure) => {
      const code = apiErrorCode(failure);
      if (code === "evidence_review_not_independent") {
        setError("You submitted this evidence. Another active operator must review it.");
        return;
      }
      if (rejectScope(failure)) return;
      if (code === "invalid_due_date") setError("Choose today or a later UTC date.");
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else setError("Could not record the review. Try again.");
    });
  }

  const crumbs = (
    <Breadcrumbs label="Evidence request navigation">
      <BreadcrumbItem href={workspaceHref("controls")}>Controls</BreadcrumbItem>
      {ready && <BreadcrumbItem href={controlHref(record.control.id)}>{record.control.title}</BreadcrumbItem>}
      <BreadcrumbItem isCurrent>Evidence request</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (missing) {
    return (
      <Page type="record" title="Evidence request" breadcrumbs={crumbs}>
        <RecordNotFound title="Evidence request not found" back={{ href: workspaceHref("controls"), label: "Back to controls" }} />
      </Page>
    );
  }
  if (status === "unavailable") {
    return (
      <Page type="record" title="Evidence request" breadcrumbs={crumbs}>
        <PageUnavailable back={{ href: workspaceHref("controls"), label: "Back to controls" }} />
      </Page>
    );
  }
  if (status === "error") {
    return (
      <Page type="record" title="Evidence request" breadcrumbs={crumbs}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load the evidence request."
          description="Try again."
          onRetry={() => setAttempt((current) => current + 1)}
        />
      </Page>
    );
  }
  if (!ready) {
    return (
      <Page type="record" title="Evidence request" breadcrumbs={crumbs}>
        <PageSkeleton kind="record" label="Loading evidence request" />
      </Page>
    );
  }

  const { control, request } = record;
  const isRetired = Boolean(control.retirement);
  const waiting = awaitsSubmission(request);
  const canSubmit = !isRetired && waiting && request.assigneeActive && request.assigneeMemberId === access.memberId;
  const canReassign = !isRetired && waiting && meets(access, MANAGE_CONTROL_REQUIRES);
  const canReview = !isRetired && Boolean(changesControl(access, control) && request.submission && !request.review);
  const loadingReview = action?.kind === "review" && !reviewSubject && busy;
  const reviewLoadFailed = action?.kind === "review" && !reviewSubject && !busy && Boolean(error);
  const onAuthFailure = (failure?: ApiError) => { void rejectReadScope(failure ?? new ControlScopeError()); };
  const menuItems: DropdownMenuOption[] = canReassign
    ? [
        { label: "Reassign", isDisabled: Boolean(action) || busy, onClick: () => open({ kind: "reassign" }) },
        { label: "Change due date", isDisabled: Boolean(action) || busy, onClick: () => open({ kind: "due" }) },
      ]
    : [];
  const primaryAction = canSubmit ? (
    <Button label="Submit evidence" variant="primary" isDisabled={Boolean(action) || busy}
      onClick={() => open({ kind: "submit" })} />
  ) : canReview ? (
    <Button label="Review submission" variant="primary" isLoading={loadingReview} isDisabled={Boolean(action) || busy}
      onClick={() => startReview(request)} />
  ) : undefined;
  const hasRelated = Boolean(request.review?.followUpRequestId || request.followsUpOn);

  const overlays = (
    <>
      <OverlayPresence value={canSubmit && action?.kind === "submit"}>
        <ControlEvidenceSubmission access={access} request={request} busy={busy} error={error} onCancel={close}
          onConfirm={(choice) => saveSubmission(request, choice)} onScopeError={rejectReadScope} />
      </OverlayPresence>
      <OverlayPresence value={canReassign && action?.kind === "reassign"}>
        <ReassignEvidenceRequestDialog access={access} request={request} busy={busy} error={error} onCancel={close}
          onConfirm={(input) => saveReassignment(request, input)} onAuthFailure={onAuthFailure} />
      </OverlayPresence>
      <OverlayPresence value={canReassign && action?.kind === "due"}>
        <DueDateDialog subtitle={control.title} count={1} busy={busy} error={error} onCancel={close}
          onConfirm={(input) => saveDueDate(request, input)} />
      </OverlayPresence>
      <OverlayPresence value={canReview && action?.kind === "review" && reviewSubject ? reviewSubject : null}>
        {(activeSubject) => (
          <EvidenceRequestReviewForm access={access} request={activeSubject} busy={busy} error={error} onCancel={close}
            onConfirm={saveReview} onAuthFailure={onAuthFailure} />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={request.prompt}
      headingRef={heading}
      primaryAction={primaryAction}
      secondaryActions={menuItems.length > 0 ? (
        <PageHeaderMenu label="More evidence request actions" isDisabled={Boolean(action) || busy} items={menuItems} />
      ) : undefined}
      notice={reviewLoadFailed && action?.kind === "review" ? (
        <PageFailure
          kind="load"
          headingLevel={2}
          title={error}
          onRetry={() => loadReview(action.source, reviewNeedsRefresh)}
          action={<Button label="Cancel review" variant="ghost" onClick={close} />}
        />
      ) : undefined}
      facts={<RequestFacts control={control} request={request} />}
      overlays={overlays}
    >
      {request.submission && (
        <Region title="Submission" level={2}>
          <TightStack>
            <Heading level={3}>{request.submission.evidence.title}</Heading>
            <SubmittedBy submission={request.submission} />
            <ManualEvidenceDetails evidence={request.submission.evidence} file={request.submission.document}
              canDownload={access.role === "operator"} hideControlRevision />
          </TightStack>
        </Region>
      )}
      {request.review && (
        <Region title="Internal review" level={2}>
          <ReviewFacts review={request.review} />
        </Region>
      )}
      {hasRelated && (
        <Region title="Related requests" level={2}>
          <Rows aria-label="Related requests">
            {request.review?.followUpRequestId && (
              <ListRow
                title="Open follow-up request"
                href={evidenceRequestHref(request.controlId, request.review.followUpRequestId)}
              />
            )}
            {request.followsUpOn && (
              <ListRow
                title="Open parent request"
                href={evidenceRequestHref(request.controlId, request.followsUpOn.requestId)}
              />
            )}
          </Rows>
        </Region>
      )}
      <RecordComments key={`comments:${request.id}`} access={access} kind="evidence_request" recordId={request.id}
        onAccessError={rejectReadScope} />
      <RequestHistory request={request} canDownload={access.role === "operator"} level={2} />
    </Page>
  );
}
