import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { bounded } from "../program-scope/useScopeRecords";
import { workspaceHref } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { PageHeader, PageHeaderMenu } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import ControlEvidenceSubmission from "./ControlEvidenceSubmission";
import { EvidenceRequestStatus, RequestHistory, ReviewFacts, SubmittedBy } from "./EvidenceRequestFacts";
import EvidenceRequestReviewForm from "./EvidenceRequestReviewForm";
import {
  awaitsSubmission,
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
import { ControlApiError, ControlScopeError, listControlRevisions, type Control } from "./transport";

type Loaded = { control: Control; request: EvidenceRequest };
type Action = { kind: "submit" } | { kind: "reassign" } | { kind: "review"; source: EvidenceRequest };

function validateControlRevisions(revisions: Control[], nextBefore: string | null): Control {
  const latest = revisions[0];
  if (
    !latest
    || revisions.length > 30
    || revisions.some((revision, index) => index > 0 && revision.revision >= revisions[index - 1]!.revision)
    || (nextBefore !== null && nextBefore !== String(revisions.at(-1)?.revision))
  ) {
    throw new ControlScopeError();
  }
  return latest;
}

function RequestSkeleton() {
  return (
    <VStack gap={4} role="status" aria-busy="true" aria-label="Loading evidence request">
      <VStack gap={2}>
        <Skeleton width="40%" height="var(--spacing-7)" />
        <Skeleton width="70%" height="var(--spacing-4)" />
      </VStack>
      <Panel>
        <VStack gap={3}>
          <Skeleton width="100%" height="var(--spacing-10)" />
        </VStack>
      </Panel>
    </VStack>
  );
}

/** The request's header facts strip (DESIGN.md pattern 1): at most five facts, stacked on narrow screens. */
function RequestFacts({ control, request }: { control: Control; request: EvidenceRequest }) {
  const stacked = useNarrowViewport();
  const controlChanged = control.revision !== request.controlRevision || control.title !== request.controlTitle;
  return (
    <Panel>
      <MetadataList
        orientation={stacked ? "vertical" : "horizontal"}
        columns={stacked ? undefined : "multi"}
        label={stacked ? { position: "top" } : undefined}
      >
        <MetadataListItem label="Status">
          <EvidenceRequestStatus request={request} />
        </MetadataListItem>
        <MetadataListItem label="Control">
          <VStack gap={0.5}>
            <Text type="body">
              {controlChanged
                ? `${request.controlTitle} · Revision ${request.controlRevision}`
                : <><Link href={controlHref(control.id)} hasUnderline>{request.controlTitle}</Link> · Revision {request.controlRevision}</>}
            </Text>
            {controlChanged && (
              <Text type="supporting" color="secondary">
                Current control · <Link href={controlHref(control.id)} hasUnderline>{control.title}</Link> · Revision {control.revision}
              </Text>
            )}
          </VStack>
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
            <VStack gap={0.5}>
              <Text type="body"><DateText value={request.period.start} /> – <DateText value={request.period.end} /></Text>
              {request.period.reassignedFromMemberId && (
                <Text type="supporting" color="secondary">
                  Asked of the control owner because the named assignee is no longer an active operator.
                </Text>
              )}
            </VStack>
          </MetadataListItem>
        )}
      </MetadataList>
    </Panel>
  );
}

/** DESIGN.md pattern 1 (record detail): one evidence request with its facts strip, header actions, submission, review and history. */
export default function FocusedEvidenceRequest({ access, focus, onAccessChange }: {
  access: WorkspaceAccess;
  focus: FocusedEvidenceRequestTarget | null;
  onAccessChange: (failure?: ApiError) => void;
}) {
  const [record, setRecord] = useState<Loaded>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">("loading");
  const [attempt, setAttempt] = useState(0);
  const [action, setAction] = useState<Action>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [reviewSubject, setReviewSubject] = useState<EvidenceRequest>();
  const [reviewNeedsRefresh, setReviewNeedsRefresh] = useState(false);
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
  useRecordTitle(ready ? record.control.title : undefined);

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
    setStatus("unavailable");
    if (isAuthFailure) onAccessChange(failure);
    return true;
  }, [onAccessChange]);
  const rejectReadScope = useCallback((failure: unknown) => rejectScope(failure, [404]), [rejectScope]);

  useLayoutEffect(() => () => mutation.current?.abort(), []);

  useLayoutEffect(() => {
    if (!controlId || !requestId) {
      setRecord(undefined);
      setStatus("unavailable");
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
      const { revisions, nextBefore } = await listControlRevisions(access, controlId, null, bounded(signal));
      if (signal.aborted) return;
      const latest = validateControlRevisions(revisions, nextBefore);
      const request = await readEvidenceRequest(access, latest.id, requestId, bounded(signal));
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
      heading.current.focus();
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
      await operation(bounded(controller.signal));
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
        setRecord((loaded) => loaded && { ...loaded, request: current });
        setAction(undefined);
        toast.failed(awaitsSubmission(current)
          ? "The evidence request or selected record is unavailable."
          : "Evidence is already submitted.");
        return;
      }
      if (signal.aborted) return;
      submissionKeys.current = undefined;
      setRecord((current) => current && { ...current, request: saved });
      pendingHeadingFocus.current = true;
      setAction(undefined);
      toast.done("Evidence submitted.");
    }, (failure) => {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "evidence_request_assignee_required" || code === "evidence_request_already_submitted") {
        refreshRequest(code === "evidence_request_already_submitted" ? "Evidence is already submitted."
          : "Only the assigned operator can submit evidence.");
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
    if (requestKey.current?.key !== key) requestKey.current = { key, id: crypto.randomUUID() };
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
        setRecord((loaded) => loaded && { ...loaded, request: current });
        if (!awaitsSubmission(current)) {
          setAction(undefined);
          toast.failed("Evidence is already submitted.");
        } else {
          setError("The new assignee is unavailable.");
        }
        return;
      }
      if (signal.aborted) return;
      requestKey.current = undefined;
      setRecord((current) => current && { ...current, request: saved });
      pendingHeadingFocus.current = true;
      setAction(undefined);
      toast.done("Evidence request reassigned.");
    }, (failure) => {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "evidence_request_not_open") refreshRequest("Evidence is already submitted.");
      else if (rejectScope(failure)) return;
      else if (code === "evidence_request_assignee_role_not_allowed") setError("Only an operator or a participant can be asked for evidence.");
      else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else setError("Could not reassign the request. Try again.");
    });
  }

  function loadReview(source: EvidenceRequest, refreshing = false) {
    void run(async (signal) => {
      const current = await readReviewSubject(access, source, signal);
      if (signal.aborted) return;
      setRecord((loaded) => loaded && { ...loaded, request: current });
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
        let current: EvidenceRequest;
        try {
          current = await readReviewSubject(access, request, signal);
        } catch (readFailure) {
          if (signal.aborted) return;
          if (rejectReadScope(readFailure)) return;
          throw readFailure;
        }
        if (signal.aborted) return;
        setRecord((loaded) => loaded && { ...loaded, request: current });
        if (stale || current.review) {
          setReviewSubject(undefined);
          setAction(undefined);
          toast.failed(current.review ? "A review is already recorded." : "Submission refreshed. Review it again before recording a decision.");
        } else {
          setError(draft.kind === "follow_up_requested" ? "The follow-up assignee is unavailable." : "Could not record the review. Try again.");
        }
        return;
      }
      if (signal.aborted) return;
      requestKey.current = undefined;
      setRecord((loaded) => loaded && { ...loaded, request: saved });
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
      const code = failure instanceof ControlApiError ? failure.code : undefined;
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

  if (!focus || status === "unavailable") {
    return (
      <VStack gap={4}>
        {crumbs}
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Evidence request unavailable.</Heading>}
          description="This evidence request could not be found in the current workspace."
        />
      </VStack>
    );
  }
  if (status === "error") {
    return (
      <VStack gap={4}>
        {crumbs}
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the evidence request.</Heading>}
          description="Try again."
          endContent={<Button label="Retry" variant="secondary" onClick={() => setAttempt((current) => current + 1)} />}
        />
      </VStack>
    );
  }
  if (!ready) {
    return (
      <VStack gap={4}>
        {crumbs}
        <RequestSkeleton />
      </VStack>
    );
  }

  const { control, request } = record;
  const waiting = awaitsSubmission(request);
  const canSubmit = waiting && request.assigneeActive && request.assigneeMemberId === access.memberId;
  const canReassign = waiting && access.role === "operator";
  const canReview = Boolean(request.submission && !request.review);
  const loadingReview = action?.kind === "review" && !reviewSubject && busy;
  const reviewLoadFailed = action?.kind === "review" && !reviewSubject && !busy && Boolean(error);
  const onAuthFailure = (failure?: ApiError) => { void rejectReadScope(failure ?? new ControlScopeError()); };
  const menuItems: DropdownMenuOption[] = canReassign
    ? [{ label: "Reassign", isDisabled: Boolean(action) || busy, onClick: () => open({ kind: "reassign" }) }]
    : [];
  const primaryAction = canSubmit ? (
    <Button label="Submit evidence" variant="primary" isDisabled={Boolean(action) || busy}
      onClick={() => open({ kind: "submit" })} />
  ) : canReview ? (
    <Button label="Review submission" variant="primary" isLoading={loadingReview} isDisabled={Boolean(action) || busy}
      onClick={() => startReview(request)} />
  ) : undefined;
  const hasRelated = Boolean(request.review?.followUpRequestId || request.followsUpOn);

  return (
    <VStack as="section" aria-label="Evidence request" gap={4}>
      {crumbs}
      <PageHeader
        title="Evidence request"
        description={request.prompt}
        headingRef={heading}
        primaryAction={primaryAction}
        secondaryActions={menuItems.length > 0 ? (
          <PageHeaderMenu label="More evidence request actions" isDisabled={Boolean(action) || busy} items={menuItems} />
        ) : undefined}
      />
      {reviewLoadFailed && action?.kind === "review" && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>{error}</Heading>}
          endContent={(
            <HStack gap={2} wrap="wrap">
              <Button label="Retry" variant="secondary" onClick={() => loadReview(action.source, reviewNeedsRefresh)} />
              <Button label="Cancel review" variant="ghost" onClick={close} />
            </HStack>
          )}
        />
      )}
      <RequestFacts control={control} request={request} />
      {request.submission && (
        <Region title="Submission" level={2}>
          <Panel>
            <VStack gap={2}>
              <Heading level={3}>{request.submission.evidence.title}</Heading>
              <SubmittedBy submission={request.submission} />
              <ManualEvidenceDetails evidence={request.submission.evidence} file={request.submission.document}
                canDownload={access.role === "operator"} />
            </VStack>
          </Panel>
        </Region>
      )}
      {request.review && (
        <Region title="Internal review" level={2}>
          <Panel>
            <ReviewFacts review={request.review} />
          </Panel>
        </Region>
      )}
      {hasRelated && (
        <Region title="Related requests" level={2}>
          <HStack gap={3} wrap="wrap">
            {request.review?.followUpRequestId && (
              <Link href={evidenceRequestHref(request.controlId, request.review.followUpRequestId)} hasUnderline>
                Open follow-up request
              </Link>
            )}
            {request.followsUpOn && (
              <Link href={evidenceRequestHref(request.controlId, request.followsUpOn.requestId)} hasUnderline>
                Open parent request
              </Link>
            )}
          </HStack>
        </Region>
      )}
      <RequestHistory request={request} canDownload={access.role === "operator"} level={2} />
      {canSubmit && action?.kind === "submit" && (
        <ControlEvidenceSubmission access={access} request={request} busy={busy} error={error} onCancel={close}
          onConfirm={(choice) => saveSubmission(request, choice)} onScopeError={rejectReadScope} />
      )}
      {canReassign && action?.kind === "reassign" && (
        <ReassignEvidenceRequestDialog access={access} request={request} busy={busy} error={error} onCancel={close}
          onConfirm={(input) => saveReassignment(request, input)} onAuthFailure={onAuthFailure} />
      )}
      {canReview && action?.kind === "review" && reviewSubject && (
        <EvidenceRequestReviewForm access={access} request={reviewSubject} busy={busy} error={error} onCancel={close}
          onConfirm={saveReview} onAuthFailure={onAuthFailure} />
      )}
    </VStack>
  );
}
