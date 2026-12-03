// Per-check independent review dispositions, historical snapshots & follow-up threads (IAN-13).
// External security review finding/report/retest tracking is separate from this surface.
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import ExceptionGovernance from "../check-exceptions/ExceptionGovernance";
import { CheckTimestamp } from "../WorkspaceOverview";
import { DispositionSection } from "./DispositionSection";
import { FollowUpComposer } from "./FollowUpComposer";
import { FollowUpThreadList } from "./FollowUpThreadList";
import { FollowUpStatusBadge, ReviewDispositionBadge } from "./ReviewBadges";
import { RevisionHistorySection } from "./RevisionHistorySection";
import type { ConfirmedReview404, ReviewNotFoundScope } from "./types";
import { useAuditorReview } from "./useAuditorReview";
import "./auditor-review.css";

export { FollowUpStatusBadge, ReviewDispositionBadge };
export type { ConfirmedReview404, ReviewNotFoundScope };

export default function AuditorReview({
  checkId,
  access,
  confirmed404,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  checkId: string;
  access: WorkspaceAccess;
  confirmed404?: ConfirmedReview404;
  /** Receives the evidence now on screen and its revision. */
  onEvidenceSynced: (evidence: Check, evidenceRevisionDigest: string) => void;
  onReviewNotFound: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [resetGeneration, setResetGeneration] = useState(0);
  const [missingHistoricalException, setMissingHistoricalException] = useState<string>();
  const handleResetDrafts = useCallback(() => {
    setResetGeneration((value) => value + 1);
  }, []);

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
  } = useAuditorReview({
    checkId,
    access,
    confirmed404,
    onEvidenceSynced,
    onReviewNotFound,
    onAccessChange,
    onResetDrafts: handleResetDrafts,
  });

  const reviewedObservations = state.kind === "ready" ? state.review.evidence.observations : [];
  const historicalFailure = state.kind === "ready" && snapshot?.kind === "ready"
    && snapshot.receipt.evidence.status === "failed"
    && snapshot.receipt.evidenceRevisionDigest !== state.review.evidenceRevisionDigest
    && access.workspaceId !== "demo" ? snapshot.receipt.evidenceRevisionDigest : undefined;

  return (
    <VStack as="section" gap={3} aria-labelledby="independent-review-heading" className="auditor-review-section">
      <div className="auditor-review-card">
        <div className="auditor-review-card-header">
          <HStack gap={3} justify="between" vAlign="start" wrap="wrap">
            <VStack gap={1} className="auditor-review-header-title">
              <Text as="span" className="auditor-review-eyebrow">Auditor attestation</Text>
              <Heading level={3} id="independent-review-heading">Independent review</Heading>
              <Text as="p" type="supporting" color="secondary">
                Tracked separately from the automated check outcome and bound to this evidence revision.
              </Text>
            </VStack>
            {state.kind === "ready" && (
              <ReviewDispositionBadge disposition={state.review.disposition} />
            )}
          </HStack>
        </div>

        <VStack gap={4} className="auditor-review-card-body">
          {state.kind === "loading" && (
            <Spinner label="Loading independent review" />
          )}

          {state.kind === "unavailable" && (
            <Banner
              status="info"
              title="Independent review unavailable"
              description="Independent review records are not available for this check in the current scope. Check observations and evidence export remain available."
              endContent={<Button label="Retry" variant="secondary" size="sm" onClick={() => reloadReview(false)} />}
            />
          )}

          {state.kind === "forbidden" && (
            <Banner
              status="warning"
              role="alert"
              title="Independent review access unavailable"
              description="Your current session does not have permission to view independent review records for this check."
            />
          )}

          {state.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Could not load independent review"
              description={
                state.acknowledgedBeforeError
                  ? "Your submission was already acknowledged and retired so it will not be sent again. Reload independent review records before taking another review action."
                  : "Independent review records could not be retrieved. Reload the current review before taking another review action."
              }
              endContent={<Button label="Retry" variant="secondary" size="sm" onClick={() => reloadReview(false)} />}
            />
          )}

          {state.kind === "ready" && (
            <>
              {state.refreshError && (
                <Banner
                  status="warning"
                  role="status"
                  title={state.refreshError}
                  description={<>Showing review state loaded at <CheckTimestamp value={state.loadedAt} />.</>}
                  endContent={<Button label="Retry" variant="secondary" size="sm" onClick={() => reloadReview(false)} />}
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
                      {feedback.currentRevisionDigest && (
                        <>
                          {" "}Current digest:{" "}
                          <Code size="inherit" className="auditor-digest">{feedback.currentRevisionDigest}</Code>
                        </>
                      )}
                    </>
                  }
                  endContent={
                    <Button
                      label={feedback.refreshEvidence ? "Reload latest revision" : "Reload review"}
                      variant="secondary"
                      size="sm"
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
                  role="status"
                  title="Current evidence revision reloaded"
                  description={feedback.message}
                />
              )}

              {feedback?.kind === "success" && (
                <Banner
                  status="success"
                  role="status"
                  title={feedback.message}
                />
              )}

              <DispositionSection
                review={state.review}
                role={access.role}
                busy={busy}
                inspectedDigest={inspectedDigest}
                reloadGeneration={reloadGeneration}
                resetGeneration={resetGeneration}
                onToggleSnapshot={toggleSnapshot}
                onSubmitDisposition={submitDisposition}
              />

              <RevisionHistorySection
                history={state.review.dispositionHistory}
                snapshot={snapshot}
                snapshotSupplement={historicalFailure && (missingHistoricalException === historicalFailure ? (
                  <Banner status="info" title="Historical exception unavailable"
                    endContent={<Button label="Retry historical exception" variant="secondary" size="sm"
                      onClick={() => setMissingHistoricalException(undefined)} />} />
                ) : (
                  <ExceptionGovernance
                    key={`${access.workspaceId}:${access.memberId}:${access.role}:${checkId}:${historicalFailure}`}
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

              <Divider />

              {state.review.evidence.status === "failed" && access.workspaceId !== "demo" && (
                <>
                  <ExceptionGovernance
                    key={`${access.workspaceId}:${access.memberId}:${access.role}:${checkId}:${state.review.evidenceRevisionDigest}`}
                    access={access}
                    checkId={checkId}
                    digest={state.review.evidenceRevisionDigest}
                    revalidateSession={revalidateSession}
                    onCheckUnavailable={onAccessChange}
                    reloadEvidence={() => reloadReview(false)}
                  />
                  <Divider />
                </>
              )}

              <VStack as="section" gap={3} aria-labelledby="follow-ups-heading">
                <FollowUpComposer
                  followUps={state.review.followUps}
                  observations={reviewedObservations}
                  role={access.role}
                  busy={busy}
                  reloadGeneration={reloadGeneration}
                  resetGeneration={resetGeneration}
                  onSubmitFollowUp={submitFollowUp}
                />

                <FollowUpThreadList
                  followUps={state.review.followUps}
                  currentDigest={state.review.evidenceRevisionDigest}
                  observations={reviewedObservations}
                  loadedReceipts={loadedReceipts}
                  role={access.role}
                  busy={busy}
                  inspectedDigest={inspectedDigest}
                  onInspectSnapshot={toggleSnapshot}
                  onRespond={respondToFollowUp}
                  onResolve={resolveFollowUp}
                />
              </VStack>
            </>
          )}
        </VStack>
      </div>
    </VStack>
  );
}
