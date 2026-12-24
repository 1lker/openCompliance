import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { loadSourceTasks } from "../connector-remediation/transport";
import ControlDefinitionForm from "../controls/ControlDefinitionForm";
import {
  ControlScopeError, listControlRevisions, type Control, type ControlDefinition,
} from "../controls/transport";
import { invalidateControlData } from "../controls/useControlRegister";
import { personInSentence } from "../program-scope/ScopeRecords";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, EmptyState, InlineFacts, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { InlineRowSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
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

const FAILURES: Record<string, string> = {
  get revision_changed() { return translate("shell-home:savedChanges.decideAgain"); },
  get control_excluded() { return translate("theControlIsAlreadyExcluded"); },
  get invalid_remediation_owner() { return translate("chooseAnOperatorOfThisWorkspaceToOwn"); },
  get request_id_reused() { return translate("thisReviewWasAlreadySentWithOtherDetails"); },
  get remediation_conflict() { return translate("theRemediationItemChangedSinceYouOpenedThe"); },
  get review_interval_too_long() { return translate("theReviewIntervalWouldPutTheNextReview"); },
  get review_interval_set() { return translate("theControlHasAReviewIntervalNowWhich"); },
};

/** What the interval dialog says, where the interval is the thing to change. */
const INTERVAL_FAILURES: Record<string, string> = {
  get review_interval_too_long() { return translate("thatIntervalWouldPutTheNextReviewAfter"); },
};

const REMEDIATION_COPY: DecisionCopy = {
  get openTitle() { return translate("openItem"); },
  get subtitle() { return translate("theOwnerMakesTheControlMeetWhatIt"); },
  get severityDescription() { return translate("setsTheDefaultDueDateCountedFromThe"); },
  get closeSubtitle() { return translate("noCheckRunCanCloseAnItemA"); },
};

function failureMessage(failure: unknown, messages: Record<string, string> = FAILURES) {
  return failure instanceof ApiError && failure.code && messages[failure.code]
    ? messages[failure.code]!
    : translate("couldNotSaveTryAgain");
}

/** A failure that ends the session or the operator's access: the page handles it, not the drawer. */
function isAccessFailure(failure: unknown) {
  return failure instanceof ControlScopeError || isAuthError(failure);
}

/** The remediation item a "needs work" review opened, with what an operator does to it. */
function ReviewRemediation({ access, control, review, onAccessError, onChanged }: {
  access: WorkspaceAccess;
  control: Control;
  review: ControlReview;
  onAccessError: (failure: unknown) => boolean;
  onChanged?: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = [...controlReviewKeys.control(access, control.id), "remediation", review.id] as const;
  const tasks = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => loadSourceTasks("control_review", review.id, withRequestTimeout(signal)),
  });
  const failure = tasks.error;
  useEffect(() => {
    if (failure instanceof ControlScopeError) onAccessError(failure);
  }, [failure, onAccessError]);
  const item = tasks.data?.[0];
  // A failed load has nothing to show; a failed refresh keeps the row it had.
  const failed = tasks.isError && !isAccessFailure(failure) && (
    <PageFailure
      kind={item ? "refresh" : "load"}
      announcement="alert"
      title={item ? t("couldNotRefreshTheRemediationItem") : t("couldNotLoadTheRemediationItem")}
      onRetry={() => void tasks.refetch()}
    />
  );
  if (tasks.isPending && !tasks.isError) return <InlineRowSkeleton label={t("loadingRemediationItem")} />;
  if (!item) return failed || null;
  return (
    <TightStack>
      {failed}
      <DecisionRemediation label={t("remediationItem")} sourceKind="control_review" sourceId={review.id} item={item}
        copy={REMEDIATION_COPY} access={access} linked={null}
        onSaved={(message) => {
          void queryClient.invalidateQueries({ queryKey: key, exact: true });
          onChanged?.();
          toast.done(message);
        }}
        onOutdated={() => void tasks.refetch()}
        onAccessChange={(error) => { onAccessError(error); }} />
    </TightStack>
  );
}

/** The Reviews section while it loads: its facts strip and two history entries, in the same places. */
function ReviewsPending() {
  const { t } = useTranslation("controls-frameworks");
  return <RegionSkeleton label={t("loadingReviews")} rows={3} />;
}

/** The review fields of a control that a review or an interval change moves. */
export type ControlSchedule = Pick<Control, "reviewDueOn" | "reviewIntervalMonths" | "reviewState">;

/** The review schedule of one control, its recorded reviews, and the review action. */
export default function ControlReviews({
  access,
  control,
  canChange,
  reviewInHeader = false,
  reviewFocusTarget,
  pendingReviewOpen = false,
  onReviewOpenHandled,
  pendingIntervalOpen = false,
  onIntervalOpenHandled,
  onAccessError,
  onReloadControl,
  onControlChange,
  onRefreshEvidence,
  onRefreshControl,
}: {
  access: WorkspaceAccess; control: Control;
  /** Whether the member may change this control: only then do they record reviews or set the interval. */
  canChange: boolean;
  /** True when "Record review" is already the control page header's primary action. */
  reviewInHeader?: boolean;
  /** Header "Record review" button ref to restore focus to when `reviewInHeader` is true. */
  reviewFocusTarget?: RefObject<HTMLButtonElement | null>;
  /** One-shot flag from the control page header to open the Record review drawer once. */
  pendingReviewOpen?: boolean;
  /** Consumes `pendingReviewOpen` so revisiting Details never reopens the drawer automatically. */
  onReviewOpenHandled?: () => void;
  /** One-shot flag from the control page header menu to open the review interval dialog once. */
  pendingIntervalOpen?: boolean;
  /** Consumes `pendingIntervalOpen` so revisiting Details never reopens the dialog automatically. */
  onIntervalOpenHandled?: () => void;
  onAccessError: (failure: unknown) => boolean;
  /** Reads the control's current revision and shows it; resolves to it, or to nothing when the read ended the page's view of the control. */
  onReloadControl: (signal: AbortSignal) => Promise<Control | undefined>;
  /** Shows a newer state of the control: its moved schedule, or the revision a review saved. */
  onControlChange: (change: ControlSchedule | Control) => void;
  /** Quietly reloads derived control health after a review or remediation update. */
  onRefreshEvidence?: () => void;
  /** Quietly reads the control again after a review of an older revision was refused, so the next one shows the newer. */
  onRefreshControl?: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = controlReviewKeys.control(access, control.id);
  const reviews = useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam, signal }) => listControlReviews(access, control.id, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
  });
  const loadFailure = reviews.error;
  useEffect(() => {
    if (loadFailure && isScopeFailure(loadFailure) && !isAuthError(loadFailure)) onAccessError(loadFailure);
  }, [loadFailure, onAccessError]);
  const [task, setTask] = useState<"review" | "change" | "interval" | null>(null);
  /** The control's revision when the review form was opened: the page reads the control again meanwhile. */
  const openedRevision = useRef(control.revision);
  const [choice, setChoice] = useState<ReviewChoice | null>(null);
  const [error, setError] = useState("");
  const request = useRef<{ key: string; id: string } | null>(null);
  const recordButton = useRef<HTMLButtonElement>(null);
  const closeFocusCleanup = useRef<(() => void) | null>(null);
  useEffect(() => () => {
    closeFocusCleanup.current?.();
    closeFocusCleanup.current = null;
  }, []);
  /**
   * Waits for the read of this control's reviews that `invalidateControlData` has just started, so a save
   * settles once the list shows it, without sending that read a second time.
   */
  function waitForReviews() {
    return queryClient.refetchQueries({ queryKey: key, exact: true }, { cancelRefetch: false });
  }
  const record = useMutation({
    mutationFn: ({ review, signal }: { review: ReviewRequest; signal: AbortSignal }) =>
      recordControlReview(access, control.id, review, signal),
    onSuccess: () => {
      invalidateControlData(queryClient, access);
      return waitForReviews();
    },
  });
  const interval = useMutation({
    mutationFn: ({ months, signal }: { months: number | null; signal: AbortSignal }) =>
      setControlReviewInterval(access, control.id, months, signal),
    onSuccess: () => {
      invalidateControlData(queryClient, access);
      return waitForReviews();
    },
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

  const effectiveCanChange = canChange && !control.retirement;

  useEffect(() => {
    if (pendingReviewOpen && schedule && effectiveCanChange) {
      onReviewOpenHandled?.();
      closeFocusCleanup.current?.();
      closeFocusCleanup.current = null;
      request.current = null;
      setError("");
      openedRevision.current = control.revision;
      setTask("review");
    }
  }, [pendingReviewOpen, onReviewOpenHandled, schedule, effectiveCanChange, control.revision]);

  useEffect(() => {
    if (pendingIntervalOpen && schedule && effectiveCanChange) {
      onIntervalOpenHandled?.();
      closeFocusCleanup.current?.();
      closeFocusCleanup.current = null;
      request.current = null;
      setError("");
      setTask("interval");
    }
  }, [pendingIntervalOpen, onIntervalOpenHandled, schedule, effectiveCanChange]);

  function open(next: "review" | "interval") {
    closeFocusCleanup.current?.();
    closeFocusCleanup.current = null;
    request.current = null;
    setError("");
    openedRevision.current = control.revision;
    setTask(next);
  }

  function close() {
    setTask(null);
    setChoice(null);
    setError("");
    request.current = null;
    closeFocusCleanup.current?.();
    closeFocusCleanup.current = focusAfterClosingModals(
      () => recordButton.current ?? reviewFocusTarget?.current ?? document.getElementById("control-reviews-heading"),
    );
  }

  /** The request ID of a review: the same while the operator retries the same review, new once it changes. */
  function requestIdOf(review: object) {
    const reviewKey = JSON.stringify(review);
    if (request.current?.key !== reviewKey) request.current = { key: reviewKey, id: createRequestId() };
    return request.current.id;
  }

  async function save(review: Omit<ReviewRequest, "requestId" | "expectedRevision">, message: string) {
    setError("");
    let reloading = false;
    try {
      const signal = withRequestTimeout();
      const saved = await record.mutateAsync({
        review: { ...review, requestId: requestIdOf(review), expectedRevision: openedRevision.current }, signal,
      });
      if (review.outcome === "not_applicable") {
        // The review saved the control's next revision, which the page shows as it does a changed review's.
        reloading = true;
        const latest = await onReloadControl(signal);
        if (latest) onControlChange(latest);
      } else {
        scheduleChanged(saved.schedule);
        if (review.outcome === "needs_work") onRefreshEvidence?.();
      }
      close();
      toast.done(message);
    } catch (failure) {
      if (isAccessFailure(failure)) {
        if (reloading || !isAuthError(failure)) onAccessError(failure);
      } else {
        setError(failureMessage(failure));
        if (failure instanceof ApiError && failure.code === "revision_changed") onRefreshControl?.();
      }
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
      next.outcome === "needs_work" ? t("reviewRecordedRemediationItemOpened") : t("reviewRecorded"));
  }

  async function saveChanged(definition: ControlDefinition, id: string, signal: AbortSignal) {
    if (!choice) return undefined;
    let reloading = false;
    try {
      const saved = await record.mutateAsync({
        review: {
          outcome: "changed", note: choice.note, definition, requestId: id, expectedRevision: control.revision,
          ...(choice.nextReviewOn !== undefined ? { nextReviewOn: choice.nextReviewOn } : {}),
        },
        signal: withRequestTimeout(signal),
      });
      reloading = true;
      const { revisions } = await listControlRevisions(access, control.id, null, withRequestTimeout(signal));
      const latest = revisions[0];
      if (!latest || latest.revision < control.revision + 1) throw new Error(t("latestRevisionUnavailable"));
      return { status: saved.status === 200 ? 200 as const : 201 as const, control: latest };
    } catch (failure) {
      if (!isAccessFailure(failure)) throw failure;
      if (reloading || !isAuthError(failure)) onAccessError(failure);
      return undefined;
    }
  }

  async function saveInterval(months: number | null) {
    setError("");
    let reloading = false;
    try {
      const signal = withRequestTimeout();
      const next = await interval.mutateAsync({ months, signal });
      if (next.revision > control.revision) {
        reloading = true;
        const latest = await onReloadControl(signal);
        if (latest) onControlChange(latest);
      } else {
        scheduleChanged(next);
      }
      close();
      toast.done(t("reviewIntervalSaved"));
    } catch (failure) {
      if (isAccessFailure(failure)) {
        if (reloading || !isAuthError(failure)) onAccessError(failure);
      } else setError(failureMessage(failure, INTERVAL_FAILURES));
    }
  }

  // An excluded control asks for no review.
  const actions = schedule && effectiveCanChange && !reviewInHeader && control.applicability !== "excluded" ? (
    <Button ref={recordButton} label={t("recordReview")} variant="secondary" isDisabled={busy}
      onClick={() => open("review")} />
  ) : undefined;

  return (
    <Region title={t("reviews")} level={sectionLevel} headingId="control-reviews-heading" isFocusTarget actions={actions}>
      {reviews.isPending && !reviews.isError && <ReviewsPending />}
      {reviews.isError && !reviews.data && !isScopeFailure(reviews.error) && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadReviews")}
          onRetry={() => void reviews.refetch()}
        />
      )}
      {schedule && (
        <>
          {refreshFailed && (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title={reviews.isFetchNextPageError ? t("couldNotLoadOlderReviews") : t("couldNotRefreshReviews")}
              onRetry={() => void (reviews.isFetchNextPageError ? reviews.fetchNextPage() : reviews.refetch())}
            />
          )}
          {recorded.length === 0 ? (
            <EmptyState
              headingLevel={subsectionLevel}
              variant="first-use"
              placement="region"
              hint={t("recordOneWhenTheOwnerHasCheckedThe")}
            >
              {t("noReviewsRecordedYet")}
            </EmptyState>
          ) : (
            <Rows aria-label={t("recordedReviews")}>
              {recorded.map((review) => (
                <ListItem key={review.id} label={<LifecycleText kind="control_review" state={review.outcome} />}
                  description={(
                    <TightStack>
                      <InlineFacts
                        items={[
                          <bdi key="by">{personInSentence(review.reviewedBy)}</bdi>,
                          <DateText key="at" value={review.reviewedAt} withTime />,
                          t("revision12", { value: review.revision, second: review.resultRevision ? ` → ${review.resultRevision}` : "" }),
                        ]}
                      />
                      <WrittenText as="p">{review.note}</WrittenText>
                      {review.remediationTaskId && (
                        <ReviewRemediation
                          access={access}
                          control={control}
                          review={review}
                          onAccessError={onAccessError}
                          onChanged={onRefreshEvidence}
                        />
                      )}
                    </TightStack>
                  )} />
              ))}
            </Rows>
          )}
          {reviews.hasNextPage && (
            <Actions>
              <Button label={t("loadOlderReviews")} variant="secondary" isLoading={reviews.isFetchingNextPage}
                onClick={() => void reviews.fetchNextPage()} />
            </Actions>
          )}
        </>
      )}
      <OverlayPresence value={task === "review" && schedule ? schedule : null}>
        {(activeSchedule) => (
          <RecordReviewDrawer access={access} control={control} schedule={activeSchedule} busy={busy} error={error} onClose={close}
            onSubmit={chosen} onAccessChange={(failure) => { onAccessError(failure); }} />
        )}
      </OverlayPresence>
      <OverlayPresence value={task === "change"}>
        <ControlDefinitionForm key={control.id} access={access} initial={control}
          returnFocusFallbackRef={recordButton}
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
            toast.done(t("reviewRecordedWithTheChangedControl"));
          }} />
      </OverlayPresence>
      <OverlayPresence value={task === "interval" && schedule ? schedule : null}>
        {(activeSchedule) => (
          <ReviewIntervalDialog control={control} current={activeSchedule.intervalMonths} max={activeSchedule.intervalMonthsMax}
            busy={busy} error={error} returnFocusFallbackRef={recordButton} onClose={close}
            onSubmit={(months) => void saveInterval(months)} />
        )}
      </OverlayPresence>
    </Region>
  );
}
