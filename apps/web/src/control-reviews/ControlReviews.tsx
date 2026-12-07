import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { loadSourceTasks } from "../connector-remediation/transport";
import ControlDefinitionForm from "../controls/ControlDefinitionForm";
import {
  ControlApiError, ControlScopeError, listControlRevisions, type Control, type ControlDefinition,
} from "../controls/transport";
import { createRequestId } from "../external-findings/helpers";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import { DueText, type TimeState } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { DecisionRemediation, type DecisionCopy } from "../vendors/FindingRemediation";
import { RecordReviewDrawer, ReviewIntervalDialog, type ReviewChoice } from "./ControlReviewDrawers";
import { controlReviewKeys } from "./queries";
import {
  listControlReviews, recordControlReview, setControlReviewInterval,
  type ControlReview, type ControlReviewSchedule, type ReviewRequest,
} from "./transport";
import { useControlSectionLevel, useControlSubsectionLevel } from "../controls/outline";

const STATE: Record<NonNullable<ControlReviewSchedule["state"]>, TimeState> = {
  due_soon: "due_soon",
  due: "due_soon",
  overdue: "overdue",
};

const FAILURES: Record<string, string> = {
  revision_changed: "The control changed since you opened it. Reload it and review the current revision.",
  control_excluded: "The control is already excluded.",
  invalid_remediation_owner: "Choose an operator of this workspace to own the fix.",
  request_id_reused: "This review was already sent with other details. Close the panel and record it again.",
  remediation_conflict: "The remediation item changed since you opened the panel. Close it and try again.",
  review_interval_too_long: "The review interval would put the next review after 31 Dec 9999. Shorten the interval first.",
  review_interval_set: "The control has a review interval now, which sets its next review. Close the panel and record the review again.",
};

/** What the interval dialog says, where the interval is the thing to change. */
const INTERVAL_FAILURES: Record<string, string> = {
  review_interval_too_long: "That interval would put the next review after 31 Dec 9999. Enter a shorter one.",
};

const REMEDIATION_COPY: DecisionCopy = {
  openTitle: "Open item",
  subtitle: "The owner makes the control meet what it describes by the due date.",
  severityDescription: "Sets the default due date, counted from the review date.",
  closeSubtitle: "No check run can close an item a review opened. Record why it can close.",
};

function failureMessage(failure: unknown, messages: Record<string, string> = FAILURES) {
  return failure instanceof ControlApiError && failure.code && messages[failure.code]
    ? messages[failure.code]!
    : "Could not save. Try again.";
}

/** A failure that ends the session or the operator's access: the page handles it, not the drawer. */
function isAccessFailure(failure: unknown) {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
}

function intervalText(months: number | null) {
  if (months === null) return "No interval: each review decides when the next one is due.";
  if (months % 12 === 0) return months === 12 ? "Every year" : `Every ${months / 12} years`;
  return months === 1 ? "Every month" : `Every ${months} months`;
}

/** The remediation item's row while it loads: its state, owner and due date, and its menu, in the row's own places. */
function RemediationPending() {
  return (
    <HStack gap={3} vAlign="center" justify="between" aria-busy="true">
      <VisuallyHidden role="status">Loading remediation item</VisuallyHidden>
      {/* One line each, as tall as the row's own lines, and wrapping as they do on a narrow screen. */}
      <HStack gap={4} vAlign="center" wrap="wrap" aria-hidden="true">
        <Skeleton width="3.5rem" height="var(--spacing-6)" />
        <Skeleton width="9.5rem" height="var(--spacing-6)" />
        <Skeleton width="7rem" height="var(--spacing-6)" />
      </HStack>
      {/* The same size as the row's menu button, so the row does not change height when it loads. */}
      <HStack aria-hidden="true"><Skeleton width="var(--spacing-7)" height="var(--spacing-7)" radius={1} /></HStack>
    </HStack>
  );
}

/** The remediation item a "needs work" review opened, with what an operator does to it. */
function ReviewRemediation({ access, control, review, onAccessError }: {
  access: WorkspaceAccess; control: Control; review: ControlReview; onAccessError: (failure: unknown) => boolean;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = [...controlReviewKeys.control(access, control.id), "remediation", review.id] as const;
  const tasks = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => loadSourceTasks("control_review", review.id, bounded(signal)),
  });
  const failure = tasks.error;
  useEffect(() => {
    if (failure && isAccessFailure(failure)) onAccessError(failure);
  }, [failure, onAccessError]);
  const item = tasks.data?.[0];
  // A failed load has nothing to show; a failed refresh keeps the row it had.
  const failed = tasks.isError && !isAccessFailure(failure) && (
    <Banner status="error" role="alert" title={item ? "Could not refresh the remediation item." : "Could not load the remediation item."}
      endContent={<Button label="Retry" variant="secondary" onClick={() => void tasks.refetch()} />} />
  );
  if (tasks.isPending && !tasks.isError) return <RemediationPending />;
  if (!item) return failed || null;
  return (
    <VStack gap={2}>
      {failed}
      <DecisionRemediation label="Remediation item" sourceKind="control_review" sourceId={review.id} item={item}
        copy={REMEDIATION_COPY} access={access} linked={null}
        onSaved={(message) => {
          void queryClient.invalidateQueries({ queryKey: key, exact: true });
          toast.done(message);
        }}
        onAccessChange={(error) => { onAccessError(error); }} />
    </VStack>
  );
}

/** The Reviews section while it loads: its facts strip and two history entries, in the same places. */
function ReviewsPending() {
  const line = (width: string, height = "var(--spacing-4)") => <Skeleton width={width} height={height} />;
  return (
    <VStack gap={4} aria-busy="true">
      <VisuallyHidden role="status">Loading reviews</VisuallyHidden>
      <HStack gap={6} aria-hidden="true">
        {["min(40%, 9rem)", "min(30%, 6rem)"].map((width) => (
          <VStack key={width} gap={1}>{line("min(100%, 6rem)", "var(--spacing-3)")}{line(width)}</VStack>
        ))}
      </HStack>
      {["min(70%, 24rem)", "min(60%, 20rem)"].map((width) => (
        <VStack key={width} gap={1} aria-hidden="true">
          {line("min(40%, 9rem)")}
          {line("min(55%, 14rem)", "var(--spacing-3)")}
          {line(width)}
        </VStack>
      ))}
    </VStack>
  );
}

/** The review fields of a control that a review or an interval change moves. */
export type ControlSchedule = Pick<Control, "reviewDueOn" | "reviewIntervalMonths" | "reviewState">;

/** The review schedule of one control, its recorded reviews, and the review action. */
export default function ControlReviews({ access, control, canChange, onAccessError, onReloadControl, onControlChange }: {
  access: WorkspaceAccess; control: Control;
  /** Whether the member may change this control: only then do they record reviews or set the interval. */
  canChange: boolean;
  onAccessError: (failure: unknown) => boolean;
  /** Reads the control's current revision and shows it; resolves to it, or to nothing when the read ended the page's view of the control. */
  onReloadControl: (signal: AbortSignal) => Promise<Control | undefined>;
  /** Shows a newer state of the control: its moved schedule, or the revision a review saved. */
  onControlChange: (change: ControlSchedule | Control) => void;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = controlReviewKeys.control(access, control.id);
  const reviews = useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam, signal }) => listControlReviews(access, control.id, pageParam, bounded(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
  });
  const loadFailure = reviews.error;
  useEffect(() => {
    if (loadFailure && isScopeFailure(loadFailure)) onAccessError(loadFailure);
  }, [loadFailure, onAccessError]);
  const [task, setTask] = useState<"review" | "change" | "interval" | null>(null);
  const [choice, setChoice] = useState<ReviewChoice | null>(null);
  const [error, setError] = useState("");
  const request = useRef<{ key: string; id: string } | null>(null);
  const recordButton = useRef<HTMLButtonElement>(null);
  const moreButton = useRef<HTMLButtonElement>(null);
  const opener = useRef<"review" | "interval">("review");
  const record = useMutation({
    mutationFn: ({ review, signal }: { review: ReviewRequest; signal: AbortSignal }) =>
      recordControlReview(access, control.id, review, signal),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: key }),
  });
  const interval = useMutation({
    mutationFn: ({ months, signal }: { months: number | null; signal: AbortSignal }) =>
      setControlReviewInterval(access, control.id, months, signal),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: key, exact: true }),
  });
  const first = reviews.data?.pages[0];
  const schedule = first?.schedule;
  const recorded = reviews.data?.pages.flatMap((page) => page.reviews) ?? [];
  const busy = record.isPending || interval.isPending;
  const refreshFailed = reviews.isError && Boolean(reviews.data) && !isScopeFailure(reviews.error);

  function scheduleChanged(next: ControlReviewSchedule) {
    if (next.revision === control.revision) {
      const reviewState = next.state === "overdue" ? "overdue"
        : next.state === "due_soon" || next.state === "due" ? "due_soon"
          : next.dueOn ? "upcoming" : null;
      onControlChange({ reviewDueOn: next.dueOn, reviewIntervalMonths: next.intervalMonths, reviewState });
    }
  }

  function open(next: "review" | "interval") {
    opener.current = next;
    request.current = null;
    setError("");
    setTask(next);
  }

  function close() {
    setTask(null);
    setChoice(null);
    setError("");
    request.current = null;
    (opener.current === "interval" ? moreButton : recordButton).current?.focus();
  }

  /** The request ID of a review: the same while the operator retries the same review, new once it changes. */
  function requestIdOf(review: object) {
    const reviewKey = JSON.stringify(review);
    if (request.current?.key !== reviewKey) request.current = { key: reviewKey, id: createRequestId() };
    return request.current.id;
  }

  async function save(review: Omit<ReviewRequest, "requestId" | "expectedRevision">, message: string) {
    setError("");
    try {
      const signal = bounded(new AbortController().signal);
      const saved = await record.mutateAsync({
        review: { ...review, requestId: requestIdOf(review), expectedRevision: control.revision }, signal,
      });
      if (review.outcome === "not_applicable") {
        // The review saved the control's next revision, which the page shows as it does a changed review's.
        const latest = await onReloadControl(signal);
        if (latest) onControlChange(latest);
      } else scheduleChanged(saved.schedule);
      close();
      toast.done(message);
    } catch (failure) {
      if (isAccessFailure(failure)) onAccessError(failure);
      else setError(failureMessage(failure));
    }
  }

  function chosen(next: ReviewChoice) {
    if (next.outcome === "changed") {
      setChoice(next);
      setTask("change");
      return;
    }
    void save({
      outcome: next.outcome, note: next.note,
      ...(next.remediation ? { remediation: next.remediation } : {}),
      ...(next.nextReviewOn !== undefined ? { nextReviewOn: next.nextReviewOn } : {}),
    },
      next.outcome === "needs_work" ? "Review recorded. Remediation item opened." : "Review recorded.");
  }

  async function saveChanged(definition: ControlDefinition, id: string, signal: AbortSignal) {
    if (!choice) return undefined;
    try {
      const saved = await record.mutateAsync({
        review: {
          outcome: "changed", note: choice.note, definition, requestId: id, expectedRevision: control.revision,
          ...(choice.nextReviewOn !== undefined ? { nextReviewOn: choice.nextReviewOn } : {}),
        },
        signal: bounded(signal),
      });
      const { revisions } = await listControlRevisions(access, control.id, null, bounded(signal));
      const latest = revisions[0];
      if (!latest || latest.revision < control.revision + 1) throw new Error("Latest revision unavailable");
      return { status: saved.status === 200 ? 200 as const : 201 as const, control: latest };
    } catch (failure) {
      if (!isAccessFailure(failure)) throw failure;
      onAccessError(failure);
      return undefined;
    }
  }

  async function saveInterval(months: number | null) {
    setError("");
    try {
      scheduleChanged(await interval.mutateAsync({ months, signal: bounded(new AbortController().signal) }));
      close();
      toast.done("Review interval saved.");
    } catch (failure) {
      if (isAccessFailure(failure)) onAccessError(failure);
      else setError(failureMessage(failure, INTERVAL_FAILURES));
    }
  }

  const actions = schedule && canChange && (
    <HStack gap={2} vAlign="center">
      <Button ref={recordButton} label="Record review" variant="secondary" isDisabled={busy}
        onClick={() => open("review")} />
      <MoreMenu ref={moreButton} label="More review actions" alignment="end" isDisabled={busy} items={[
        { id: "interval", label: "Set interval", onClick: () => open("interval") },
      ]} />
    </HStack>
  );

  return (
    <Region title="Reviews" level={sectionLevel} headingId="control-reviews-heading" actions={actions}>
      {reviews.isPending && !reviews.isError && <ReviewsPending />}
      {reviews.isError && !reviews.data && !isScopeFailure(reviews.error) && (
        <Banner status="error" role="alert" title="Could not load reviews."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void reviews.refetch()} />} />
      )}
      {schedule && (
        <VStack gap={4}>
          <MetadataList orientation="horizontal" aria-label="Review schedule">
            <MetadataListItem label="Next review">
              <DueText date={schedule.dueOn} state={(schedule.state && STATE[schedule.state]) ?? "none"}
                noDateText="No review date" />
            </MetadataListItem>
            <MetadataListItem label="Review interval">{intervalText(schedule.intervalMonths)}</MetadataListItem>
          </MetadataList>
          {refreshFailed && (
            <Banner status="error" role="alert"
              title={reviews.isFetchNextPageError ? "Could not load older reviews." : "Could not refresh reviews."}
              endContent={(
                <Button label="Retry" variant="secondary"
                  onClick={() => void (reviews.isFetchNextPageError ? reviews.fetchNextPage() : reviews.refetch())} />
              )} />
          )}
          {recorded.length === 0 ? (
            <EmptyState isCompact headingLevel={subsectionLevel} title="No reviews recorded yet"
              description="Record one when the owner has checked the control." />
          ) : (
            <List aria-label="Recorded reviews" hasDividers edge="flush">
              {recorded.map((review) => (
                <ListItem key={review.id} label={<LifecycleText kind="control_review" state={review.outcome} />}
                  description={(
                    <VStack gap={2}>
                      <Text type="supporting" color="secondary">
                        <bdi>{personInSentence(review.reviewedBy)}</bdi>
                        {" · "}<DateText value={review.reviewedAt} withTime />
                        {" · "}Revision {review.revision}{review.resultRevision ? ` → ${review.resultRevision}` : ""}
                      </Text>
                      <WrittenText as="p">{review.note}</WrittenText>
                      {review.remediationTaskId && (
                        <VStack paddingInlineStart={4}>
                          <ReviewRemediation access={access} control={control} review={review} onAccessError={onAccessError} />
                        </VStack>
                      )}
                    </VStack>
                  )} />
              ))}
            </List>
          )}
          {reviews.hasNextPage && (
            <VStack hAlign="start">
              <Button label="Load older reviews" variant="secondary" isLoading={reviews.isFetchingNextPage}
                onClick={() => void reviews.fetchNextPage()} />
            </VStack>
          )}
        </VStack>
      )}
      {task === "review" && schedule && (
        <RecordReviewDrawer access={access} control={control} schedule={schedule} busy={busy} error={error} onClose={close}
          onSubmit={chosen} onAccessChange={(failure) => { onAccessError(failure); }} />
      )}
      {task === "change" && (
        <ControlDefinitionForm key={control.revision} access={access} initial={control}
          onAccessChange={(failure) => { onAccessError(failure); }}
          save={saveChanged} onCancel={close}
          onLoadLatest={async (signal) => {
            try {
              await onReloadControl(signal);
            } catch (failure) {
              // A lost session, access or control ends the page's view of the control, not just this form.
              if (!onAccessError(failure)) throw failure;
            }
          }}
          onSaved={({ control: latest }) => {
            onControlChange(latest);
            close();
            toast.done("Review recorded with the changed control.");
          }} />
      )}
      {task === "interval" && schedule && (
        <ReviewIntervalDialog control={control} current={schedule.intervalMonths} max={schedule.intervalMonthsMax}
          busy={busy} error={error} onClose={close} onSubmit={(months) => void saveInterval(months)} />
      )}
    </Region>
  );
}
