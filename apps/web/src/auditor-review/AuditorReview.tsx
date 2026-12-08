// Per-check independent review dispositions, historical snapshots & follow-up threads (IAN-13).
// External security review finding/report/retest tracking is separate from this surface.
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState } from "react";
import type { Check, WorkspaceAccess } from "../api";
import ExceptionGovernance from "../check-exceptions/ExceptionGovernance";
import { sessionScopeKey } from "../shared/access";
import type { ApiError } from "../shared/apiError";
import { ContentStack, InlineRow, TightStack } from "../ui/layout";
import { DispositionText } from "../ui/status/DispositionText";
import { reachesSection } from "../workspace-session/capabilities";
import { CheckTimestamp } from "../WorkspaceOverview";
import { DispositionSection } from "./DispositionSection";
import { FollowUpComposer } from "./FollowUpComposer";
import { FollowUpThreadList } from "./FollowUpThreadList";
import { RevisionHistorySection } from "./RevisionHistorySection";
import type { ConfirmedReview404, ReviewNotFoundScope } from "./types";
import { useAuditorReview } from "./useAuditorReview";

export type { ConfirmedReview404, ReviewNotFoundScope };

export default function AuditorReview({
  checkId,
  access,
  followUpId,
  confirmed404,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  checkId: string;
  access: WorkspaceAccess;
  followUpId?: string | null;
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
    <ContentStack as="section" aria-labelledby="independent-review-heading">
      <TightStack>
        <InlineRow justify="between" vAlign="start" fill="start">
          <TightStack>
            <Text as="span" type="supporting" color="secondary" weight="semibold">Reviewer's decision</Text>
            <Heading level={3} id="independent-review-heading">Independent review</Heading>
          </TightStack>
          {state.kind === "ready" && (
            <DispositionText disposition={state.review.disposition} />
          )}
        </InlineRow>
        <Text as="p" color="secondary">
          Tracked separately from the automated check outcome and bound to this evidence revision.
        </Text>
      </TightStack>

      <ContentStack>
        {state.kind === "loading" && (
          <Spinner label="Loading independent review" />
        )}

        {state.kind === "unavailable" && (
          <Banner
            status="warning"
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
                <Banner status="warning" title="Historical exception unavailable"
                  endContent={<Button label="Retry" variant="secondary" size="sm"
                    onClick={() => setMissingHistoricalException(undefined)} />} />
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

            <Divider />

            {state.review.evidence.status === "failed" && access.workspaceId !== "demo" && (
              <>
                <ExceptionGovernance
                  key={JSON.stringify([...sessionScopeKey(access), checkId, state.review.evidenceRevisionDigest])}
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

            <ContentStack as="section" aria-labelledby="follow-ups-heading">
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
            </ContentStack>
          </>
        )}
      </ContentStack>
    </ContentStack>
  );
}
