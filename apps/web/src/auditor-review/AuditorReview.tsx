// Per-check independent review dispositions, historical snapshots & follow-up threads (IAN-13).
// External security review finding/report/retest tracking is separate from this surface.
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { useCallback, useEffect, useRef, useState, type MutableRefObject } from "react";
import type { Check, WorkspaceAccess } from "../api";
import ExceptionGovernance from "../check-exceptions/ExceptionGovernance";
import { sessionScopeKey } from "../shared/access";
import type { ApiError } from "../shared/apiError";
import { useIsNarrow } from "../ui/breakpoints";
import { Actions, ContentStack, InlineRow, PageFailure } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { reachesSection } from "../workspace-session/capabilities";
import { DispositionSection } from "./DispositionSection";
import { FollowUpComposer } from "./FollowUpComposer";
import { FollowUpThreadList } from "./FollowUpThreadList";
import { RevisionHistorySection } from "./RevisionHistorySection";
import type { ConfirmedReview404, ReviewNotFoundScope } from "./types";
import { useAuditorReview, type AuditorReviewController } from "./useAuditorReview";

export type { ConfirmedReview404, ReviewNotFoundScope };

export default function AuditorReview({
  checkId,
  access,
  followUpId,
  confirmed404,
  controller,
  resetDraftsRef,
  omitCurrentException = false,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  checkId: string;
  access: WorkspaceAccess;
  followUpId?: string | null;
  confirmed404?: ConfirmedReview404;
  /** Pre-created review controller from `CheckDetail` so the pane renders in one step. */
  controller?: AuditorReviewController;
  resetDraftsRef?: MutableRefObject<(() => void) | undefined>;
  /** When `CheckDetail` promotes `ExceptionGovernance` above the review block, omit the duplicate here. */
  omitCurrentException?: boolean;
  /** Receives the evidence now on screen and its revision. */
  onEvidenceSynced: (evidence: Check, evidenceRevisionDigest: string) => void;
  onReviewNotFound: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [resetGeneration, setResetGeneration] = useState(0);
  const [dispositionFormOpen, setDispositionFormOpen] = useState(false);
  const [missingHistoricalException, setMissingHistoricalException] = useState<string>();
  const dispositionTriggerRef = useRef<HTMLButtonElement>(null);
  const narrow = useIsNarrow();
  const handleResetDrafts = useCallback(() => {
    setDispositionFormOpen(false);
    setResetGeneration((value) => value + 1);
  }, []);
  const handleCloseDispositionForm = useCallback(() => {
    setDispositionFormOpen(false);
  }, []);

  useEffect(() => {
    if (!resetDraftsRef) return;
    resetDraftsRef.current = handleResetDrafts;
    return () => {
      if (resetDraftsRef.current === handleResetDrafts) resetDraftsRef.current = undefined;
    };
  }, [handleResetDrafts, resetDraftsRef]);

  const internalController = useAuditorReview({
    checkId,
    access,
    confirmed404,
    enabled: controller === undefined,
    onEvidenceSynced,
    onReviewNotFound,
    onAccessChange,
    onResetDrafts: handleResetDrafts,
  });

  const {
    state,
    busy,
    feedback,
    snapshot,
    loadedReceipts,
    inspectedDigest,
    reloadGeneration,
    reloadReview,
    revalidateSession,
    toggleSnapshot,
    closeSnapshot,
    retrySnapshot,
    submitDisposition,
    submitFollowUp,
    respondToFollowUp,
    resolveFollowUp,
  } = controller ?? internalController;

  // The disposition form belongs to a ready review: when the review is reloading, unavailable or failed, it closes,
  // so a review that comes back does not return with the form already open.
  if (state.kind !== "ready" && dispositionFormOpen) setDispositionFormOpen(false);

  const reviewedObservations = state.kind === "ready" ? state.review.evidence.observations : [];
  const isReviewer = access.role === "reviewer";
  const hasCurrentRevisionDisposition = state.kind === "ready" && state.review.disposition !== "pending_review";
  const headerDisposition = state.kind === "ready"
    ? (state.review.disposition !== "pending_review"
      ? state.review.disposition
      : (state.review.engagementReviews?.find((entry) => entry.matchesCurrentRevision && entry.disposition)?.disposition?.disposition
        ?? state.review.engagementReviews?.find((entry) => entry.disposition)?.disposition?.disposition
        ?? state.review.disposition))
    : undefined;
  // Someone who cannot request a follow-up and has none to read has no section for them.
  const showFollowUps = state.kind === "ready" && (isReviewer || state.review.followUps.length > 0);
  const showException = state.kind === "ready" && state.review.evidence.status === "failed" && access.workspaceId !== "demo";
  const dispositionAction = state.kind === "ready" && isReviewer && !dispositionFormOpen ? (
    <Button
      ref={dispositionTriggerRef}
      label={hasCurrentRevisionDisposition ? "Revise disposition" : "Record disposition"}
      variant="secondary"
      isDisabled={busy}
      onClick={() => setDispositionFormOpen(true)}
    />
  ) : undefined;
  const historicalFailure = state.kind === "ready" && snapshot?.kind === "ready"
    && snapshot.receipt.evidence.status === "failed"
    && snapshot.receipt.evidenceRevisionDigest !== state.review.evidenceRevisionDigest
    && access.workspaceId !== "demo" ? snapshot.receipt.evidenceRevisionDigest : undefined;

  return (
    <ContentStack as="section" aria-labelledby="independent-review-heading">
      <InlineRow justify="between" vAlign="center">
        <InlineRow>
          <Heading level={3} id="independent-review-heading">Independent review</Heading>
          {headerDisposition && (
            <DispositionText disposition={headerDisposition} />
          )}
        </InlineRow>
        {!narrow && dispositionAction}
      </InlineRow>
      {narrow && dispositionAction && (
        <Actions stretchBelow="narrow">{dispositionAction}</Actions>
      )}

      <ContentStack>
        {state.kind === "loading" && (
          <RegionSkeleton label="Loading independent review" rows={2} />
        )}

        {state.kind === "unavailable" && (
          <PageFailure
            kind="refresh"
            announcement="status"
            title="Independent review unavailable"
            description="Independent review records are not available for this check in the current scope. Check observations and evidence export remain available."
            onRetry={() => reloadReview(false)}
          />
        )}

        {state.kind === "forbidden" && (
          <PageFailure
            kind="denied"
            title="Independent review access unavailable"
            description="Your current session does not have permission to view independent review records for this check."
          />
        )}

        {state.kind === "error" && (
          <PageFailure
            kind="load"
            title="Could not load independent review"
            description={
              state.acknowledgedBeforeError
                ? "Your submission was already acknowledged and retired so it will not be sent again. Reload independent review records before taking another review action."
                : "Independent review records could not be retrieved. Reload the current review before taking another review action."
            }
            onRetry={() => reloadReview(false)}
          />
        )}

        {state.kind === "ready" && (
          <>
            {state.refreshError && (
              <PageFailure
                kind="refresh"
                title={state.refreshError}
                loadedAt={state.loadedAt}
                onRetry={() => reloadReview(false)}
              />
            )}

            {feedback?.kind === "conflict" && (
              <Banner
                status="warning"
                role="alert"
                title="Review state conflict"
                description={
                  <>
                    {feedback.message}
                  </>
                }
                endContent={
                  <Button
                    label={feedback.refreshEvidence ? "Reload latest revision" : "Reload review"}
                    variant="secondary"
                    onClick={() => reloadReview(false)}
                  />
                }
              />
            )}

            {feedback?.kind === "error" && (
              <Banner
                status="error"
                role="alert"
                title="Review update could not be saved"
                description={feedback.message}
              />
            )}

            {feedback?.kind === "info" && (
              <Banner
                status="info"
                isDismissable
                role="status"
                title="Current evidence revision reloaded"
                description={feedback.message}
              />
            )}

            <DispositionSection
              viewer={access}
              review={state.review}
              role={access.role}
              busy={busy}
              formOpen={dispositionFormOpen}
              triggerRef={dispositionTriggerRef}
              onCloseForm={handleCloseDispositionForm}
              inspectedDigest={inspectedDigest}
              reloadGeneration={reloadGeneration}
              resetGeneration={resetGeneration}
              onToggleSnapshot={toggleSnapshot}
              onSubmitDisposition={submitDisposition}
            />

            <RevisionHistorySection
              viewer={access}
              history={state.review.dispositionHistory}
              snapshot={snapshot}
              snapshotSupplement={historicalFailure && (missingHistoricalException === historicalFailure ? (
                <PageFailure
                  kind="refresh"
                  announcement="status"
                  title="Historical exception unavailable"
                  onRetry={() => setMissingHistoricalException(undefined)}
                />
              ) : (
                <ExceptionGovernance
                  key={JSON.stringify([...sessionScopeKey(access), checkId, historicalFailure])}
                  access={access}
                  checkId={checkId}
                  digest={historicalFailure}
                  historical
                  revalidateSession={revalidateSession}
                  onCheckUnavailable={() => {
                    setMissingHistoricalException(historicalFailure);
                    retrySnapshot(historicalFailure, true);
                  }}
                  reloadEvidence={() => retrySnapshot(historicalFailure, true)}
                />
              ))}
              inspectedDigest={inspectedDigest}
              onToggleSnapshot={toggleSnapshot}
              onCloseSnapshot={closeSnapshot}
              onRetrySnapshot={retrySnapshot}
            />

            {((showException && !omitCurrentException) || showFollowUps) && <Divider />}

            {showException && !omitCurrentException && (
              <>
                <ExceptionGovernance
                  key={JSON.stringify([...sessionScopeKey(access), checkId, state.review.evidenceRevisionDigest])}
                  access={access}
                  checkId={checkId}
                  checkTitle={state.review.evidence.title}
                  digest={state.review.evidenceRevisionDigest}
                  revalidateSession={revalidateSession}
                  onCheckUnavailable={onAccessChange}
                  reloadEvidence={() => reloadReview(false)}
                />
                {showFollowUps && <Divider />}
              </>
            )}

            {showFollowUps && (
              <FollowUpComposer
                followUps={state.review.followUps}
                observations={reviewedObservations}
                role={access.role}
                busy={busy}
                reloadGeneration={reloadGeneration}
                resetGeneration={resetGeneration}
                onSubmitFollowUp={submitFollowUp}
              >
                <FollowUpThreadList
                  checkId={checkId}
                  viewer={access}
                  followUps={state.review.followUps}
                  currentDigest={state.review.evidenceRevisionDigest}
                  observations={reviewedObservations}
                  loadedReceipts={loadedReceipts}
                  role={access.role}
                  responds={reachesSection(access, "respondToFollowUp")}
                  busy={busy}
                  inspectedDigest={inspectedDigest}
                  requestedFollowUpId={followUpId}
                  onInspectSnapshot={toggleSnapshot}
                  onRespond={respondToFollowUp}
                  onResolve={resolveFollowUp}
                />
              </FollowUpComposer>
            )}
          </>
        )}
      </ContentStack>
    </ContentStack>
  );
}
