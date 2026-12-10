import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { CheckTimestamp } from "../WorkspaceOverview";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, InlineRow, Rows, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { FeedbackKindText } from "./FeedbackKindText";
import {
  formatSelectionLabel,
  isValidFeedbackText,
  roleLabel,
  type SelectionTitles,
} from "./helpers";
import { FeedbackAuthor } from "./EngagementFeedbackSection";
import { recordAuditEngagementFeedback } from "./transport";
import { EngagementApiError, type AuditEngagement, type FeedbackSelection } from "./types";
import { useFollowUpThread } from "./useEngagementFeedback";
import { useStableRequestId } from "./useStableRequestId";

export function FollowUpThreadPanel({
  titles,
  access,
  engagement,
  followUpId,
  refreshNonce,
  headingLevel = 2,
  onClose,
  onInspectSelection,
  onFeedbackCommitted,
  onEngagementMissing,
  onAuthFailure,
}: {
  titles: SelectionTitles;
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  followUpId: string;
  refreshNonce: number;
  headingLevel?: 2 | 3;
  onClose: () => void;
  onInspectSelection: (selection: FeedbackSelection) => void;
  onFeedbackCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const {
    signal,
    thread,
    loading,
    loadingMore,
    notFound,
    error,
    replyRetired,
    setReplyRetired,
    resolveRetired,
    setResolveRetired,
    refreshThread,
    markResolvedLocally,
    loadOlderReplies,
  } = useFollowUpThread({
    access,
    engagementId: engagement.id,
    followUpId,
    refreshNonce,
    onEngagementMissing,
    onAuthFailure,
  });

  const [replyNote, setReplyNote] = useState("");
  const [replyBusy, setReplyBusy] = useState(false);
  const [replyError, setReplyError] = useState("");

  const [resolutionNote, setResolutionNote] = useState("");
  const [resolveBusy, setResolveBusy] = useState(false);
  const [resolveError, setResolveError] = useState("");
  const [completedLocally, setCompletedLocally] = useState(false);

  const replyPending = useRef(false);
  const resolvePending = useRef(false);
  const completedLocallyRef = useRef(false);

  const isRevoked = Boolean(engagement.revokedAt);
  const isCompletedOnServer = Boolean(engagement.completedAt || engagement.state === "completed");
  const isCompleted = isCompletedOnServer || completedLocally;
  const isActiveEngagement = !isRevoked && !isCompleted;

  const prevSnapshotRef = useRef({
    engagement,
    engagementId: engagement.id,
    followUpId,
    isRevoked,
    isCompletedOnServer,
  });

  useEffect(() => {
    const prev = prevSnapshotRef.current;
    prevSnapshotRef.current = {
      engagement,
      engagementId: engagement.id,
      followUpId,
      isRevoked,
      isCompletedOnServer,
    };

    if (prev.engagementId !== engagement.id || prev.followUpId !== followUpId) {
      completedLocallyRef.current = false;
      setCompletedLocally(false);
      setReplyNote("");
      setReplyError("");
      setResolutionNote("");
      setResolveError("");
      return;
    }

    const engagementRefreshed = prev.engagement !== engagement;
    const lifecycleChanged = prev.isRevoked !== isRevoked || prev.isCompletedOnServer !== isCompletedOnServer;
    if (!engagementRefreshed && !lifecycleChanged) {
      return;
    }

    const wasCompletedLocally = completedLocallyRef.current;
    if (!lifecycleChanged && !wasCompletedLocally) {
      return;
    }

    const confirmedLocalCompletion =
      !isRevoked && !prev.isCompletedOnServer && isCompletedOnServer && wasCompletedLocally;
    completedLocallyRef.current = false;
    setCompletedLocally(false);
    if (!confirmedLocalCompletion) {
      setReplyError("");
      setResolveError("");
    }
  }, [engagement, followUpId, isCompletedOnServer, isRevoked]);

  const replyKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId: engagement.id,
        action: "response",
        followUpId,
        note: replyNote.trim(),
      }),
    [access.memberId, access.workspaceId, engagement.id, followUpId, replyNote],
  );
  const replyToken = useStableRequestId(replyKey);

  const resolveKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId: engagement.id,
        action: "resolution",
        followUpId,
        note: resolutionNote.trim() || null,
      }),
    [access.memberId, access.workspaceId, engagement.id, followUpId, resolutionNote],
  );
  const resolveToken = useStableRequestId(resolveKey);

  async function submitReply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!signal || signal.aborted || replyPending.current || !isActiveEngagement || !isValidFeedbackText(replyNote)) return;
    replyPending.current = true;
    setReplyBusy(true);
    setReplyError("");
    const requestId = replyToken.getRequestId("resp");

    try {
      await recordAuditEngagementFeedback(
        engagement.id,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "response",
          followUpId,
          note: replyNote.trim(),
        },
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      replyToken.rotateRequestId();
      setReplyNote("");
      setReplyRetired(true);
      toast.done("Response sent.");
      onFeedbackCommitted();
      refreshThread();
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      if (failure instanceof EngagementApiError && failure.code === "follow_up_resolved") {
        replyToken.rotateRequestId();
        markResolvedLocally();
        setReplyError("This follow-up was already resolved.");
        refreshThread();
      } else if (failure instanceof EngagementApiError && failure.code === "engagement_completed") {
        replyToken.rotateRequestId();
        completedLocallyRef.current = true;
        setCompletedLocally(true);
        setReplyError("This engagement is completed, so replies are closed.");
        onFeedbackCommitted();
        onEngagementMissing();
      } else if (failure instanceof EngagementApiError && failure.code === "request_id_reused") {
        replyToken.rotateRequestId();
        setReplyError("This request ID conflicted with a prior reply. Submit again to retry.");
      } else {
        setReplyError("Could not post response. Try again.");
      }
    } finally {
      replyPending.current = false;
      if (!signal.aborted) setReplyBusy(false);
    }
  }

  async function submitResolution(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = resolutionNote.trim();
    if (
      !signal
      || signal.aborted
      || resolvePending.current
      || !isActiveEngagement
      || (trimmed.length > 0 && !isValidFeedbackText(trimmed))
    ) {
      return;
    }

    resolvePending.current = true;
    setResolveBusy(true);
    setResolveError("");
    const requestId = resolveToken.getRequestId("res");

    try {
      await recordAuditEngagementFeedback(
        engagement.id,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "resolution",
          followUpId,
          note: trimmed.length > 0 ? trimmed : null,
        },
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      resolveToken.rotateRequestId();
      setResolutionNote("");
      setResolveRetired(true);
      toast.done("Follow-up resolved.");
      onFeedbackCommitted();
      refreshThread();
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      if (failure instanceof EngagementApiError && failure.code === "follow_up_resolved") {
        resolveToken.rotateRequestId();
        markResolvedLocally();
        setResolveError("This follow-up was already resolved.");
        refreshThread();
      } else if (failure instanceof EngagementApiError && failure.code === "engagement_completed") {
        resolveToken.rotateRequestId();
        completedLocallyRef.current = true;
        setCompletedLocally(true);
        setResolveError("This engagement is completed, so replies are closed.");
        onFeedbackCommitted();
        onEngagementMissing();
      } else if (failure instanceof EngagementApiError && failure.code === "request_id_reused") {
        resolveToken.rotateRequestId();
        setResolveError("This request ID conflicted with a prior submission. Submit again to retry.");
      } else {
        setResolveError("Could not resolve follow-up. Try again.");
      }
    } finally {
      resolvePending.current = false;
      if (!signal.aborted) setResolveBusy(false);
    }
  }

  const resolutionNoteValid = resolutionNote.trim().length === 0 || isValidFeedbackText(resolutionNote);
  const followUpItemLabel = thread ? formatSelectionLabel(thread.followUp.selection, titles) : undefined;

  return (
    <Region
      title="Follow-up thread"
      headingId="engagement-thread-heading"
      level={headingLevel}
      isFocusTarget
      meta={thread && <LifecycleText kind="follow_up" state={thread.resolved ? "resolved" : "open"} />}
      actions={<Button label="Close thread" variant="ghost" onClick={onClose} />}
    >
      <ContentStack>
        {loading && <Spinner label="Loading follow-up thread" />}

        {notFound && (
          <EmptyState
            title="Follow-up thread unavailable"
            description="This follow-up could not be found in the current engagement."
            headingLevel={3}
            isCompact
            actions={<Button label="Back to feedback ledger" variant="secondary" onClick={onClose} />}
          />
        )}

        {error && (
          <Banner
            status="error"
            role="alert"
            title={error}
            endContent={<Button label="Retry" onClick={refreshThread} />}
          />
        )}

        {thread && followUpItemLabel && (
          <>
            <InlineRow justify="between" vAlign="start">
              <TightStack>
                <Text>{followUpItemLabel}</Text>
                <FeedbackAuthor
                  memberId={thread.followUp.authorMemberId}
                  person={thread.followUp.author}
                  displayName={thread.followUp.authorDisplayName}
                  secondary={
                    <>
                      {roleLabel(thread.followUp.authorRole)}
                      {" · "}
                      <CheckTimestamp value={thread.followUp.recordedAt} />
                    </>
                  }
                />
                {thread.followUp.message && <WrittenText as="p">{thread.followUp.message}</WrittenText>}
              </TightStack>
              <Button
                label={`Inspect ${followUpItemLabel}`}
                variant="ghost"
                onClick={() => onInspectSelection(thread.followUp.selection)}
              >
                Inspect
              </Button>
            </InlineRow>

            <Divider />

            {thread.entries.length > 0 ? (
              <Rows aria-label="Follow-up replies">
                {thread.entries.map((entry) => (
                  <ListItem
                    key={entry.id}
                    align="start"
                    label={<FeedbackKindText kind={entry.kind} disposition={entry.disposition} />}
                    description={
                      <TightStack>
                        <FeedbackAuthor
                          memberId={entry.authorMemberId}
                          person={entry.author}
                          displayName={entry.authorDisplayName}
                          secondary={
                            <>
                              {roleLabel(entry.authorRole)}
                              {" · "}
                              <CheckTimestamp value={entry.recordedAt} />
                            </>
                          }
                        />
                        {entry.message && <WrittenText>{entry.message}</WrittenText>}
                      </TightStack>
                    }
                  />
                ))}
              </Rows>
            ) : (
              <Text as="p" color="secondary">No replies recorded yet.</Text>
            )}

            {thread.nextBefore && (
              <Actions stretchBelow="narrow">
                <Button
                  label="Load older replies"
                  variant="secondary"
                  isLoading={loadingMore}
                  onClick={() => void loadOlderReplies()}
                />
              </Actions>
            )}

            {replyError && <Banner status="error" role="alert" title={replyError} />}
            {resolveError && <Banner status="error" role="alert" title={resolveError} />}

            {!isActiveEngagement && !thread.resolved && !replyError && !resolveError && (
              <Text as="p" color="secondary">
                {isRevoked
                  ? "This engagement is revoked. Follow-up replies are closed."
                  : "This engagement is completed. Follow-up replies are closed."}
              </Text>
            )}

            {isActiveEngagement && !thread.resolved && access.role === "operator" && !replyRetired && (
              <form onSubmit={(event) => void submitReply(event)}>
                <FormLayout defaultOptionality="required">
                  <TextArea
                    label="Operator response"
                    value={replyNote}
                    onChange={setReplyNote}
                    isRequired
                    isDisabled={replyBusy}
                    rows={3}
                  />
                  <Actions stretchBelow="narrow">
                    <Button
                      type="submit"
                      label="Send response"
                      variant="secondary"
                      isLoading={replyBusy}
                      isDisabled={!isValidFeedbackText(replyNote)}
                    />
                  </Actions>
                </FormLayout>
              </form>
            )}

            {isActiveEngagement && !thread.resolved && access.role === "reviewer" && !resolveRetired && (
              <form onSubmit={(event) => void submitResolution(event)}>
                <FormLayout defaultOptionality="required">
                  <TextArea
                    label="Resolution note"
                    value={resolutionNote}
                    onChange={setResolutionNote}
                    isOptional
                    isDisabled={resolveBusy}
                    rows={2}
                  />
                  <Actions stretchBelow="narrow">
                    <Button
                      type="submit"
                      label="Resolve follow-up"
                      variant="secondary"
                      isLoading={resolveBusy}
                      isDisabled={!resolutionNoteValid}
                    />
                  </Actions>
                </FormLayout>
              </form>
            )}
          </>
        )}
      </ContentStack>
    </Region>
  );
}
