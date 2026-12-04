import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import { LifecycleText } from "../ui/status/LifecycleText";
import { FeedbackKindText } from "./FeedbackKindText";
import {
  formatSelectionLabel,
  isAuthError,
  isNotFoundError,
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
  onClose: () => void;
  onInspectSelection: (selection: FeedbackSelection) => void;
  onFeedbackCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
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

  const headingRef = useRef<HTMLHeadingElement>(null);
  const replyPending = useRef(false);
  const resolvePending = useRef(false);

  useEffect(() => {
    setReplyNote("");
    setReplyError("");
    setResolutionNote("");
    setResolveError("");
  }, [engagement.id, followUpId]);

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
    if (!signal || signal.aborted || replyPending.current || !isValidFeedbackText(replyNote)) return;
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
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      replyToken.rotateRequestId();
      setReplyNote("");
      setReplyRetired(true);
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
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      resolveToken.rotateRequestId();
      setResolutionNote("");
      setResolveRetired(true);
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

  const isActiveEngagement = !engagement.revokedAt;
  const resolutionNoteValid = resolutionNote.trim().length === 0 || isValidFeedbackText(resolutionNote);

  return (
    <VStack
      as="section"
      gap={4}
      className="engagements-card-surface"
      aria-labelledby="engagement-thread-heading"
    >
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Heading level={4} id="engagement-thread-heading" tabIndex={-1} ref={headingRef}>
            Follow-up thread
          </Heading>
          <Code color="secondary" className="engagements-code"><bdi>{followUpId}</bdi></Code>
          {thread && <LifecycleText kind="follow_up" state={thread.resolved ? "resolved" : "open"} />}
        </HStack>
        <Button label="Close thread" variant="ghost" size="sm" onClick={onClose} />
      </HStack>

      {loading && <Spinner label="Loading follow-up thread" />}

      {notFound && (
        <EmptyState
          title="Follow-up thread unavailable"
          description="This follow-up could not be found in the current engagement."
          headingLevel={5}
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

      {thread && (
        <>
          <VStack gap={2} className="engagements-subpanel">
            <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
              <HStack gap={2} wrap="wrap" vAlign="center">
                <FeedbackAuthor memberId={thread.followUp.authorMemberId} person={thread.followUp.author} displayName={thread.followUp.authorDisplayName} />
                <Text type="body" color="secondary">{roleLabel(thread.followUp.authorRole)}</Text>
                <Text type="supporting" color="secondary">
                  <CheckTimestamp value={thread.followUp.recordedAt} />
                </Text>
              </HStack>
              <Button
                label={`Inspect ${formatSelectionLabel(thread.followUp.selection, titles)}`}
                variant="ghost"
                size="sm"
                onClick={() => onInspectSelection(thread.followUp.selection)}
              />
            </HStack>
            {thread.followUp.message && (
              <Text as="p" className="engagements-pre">{thread.followUp.message}</Text>
            )}
          </VStack>

          {thread.entries.length > 0 ? (
            <List density="compact" hasDividers edge="flush">
              {thread.entries.map((entry) => (
                <ListItem
                  key={entry.id}
                  label={
                    <HStack gap={2} wrap="wrap" vAlign="center">
                      <FeedbackKindText kind={entry.kind} />
                      <FeedbackAuthor memberId={entry.authorMemberId} person={entry.author} displayName={entry.authorDisplayName} />
                      <Text type="body" color="secondary">{roleLabel(entry.authorRole)}</Text>
                    </HStack>
                  }
                  description={
                    <VStack as="span" gap={1}>
                      {entry.message && <Text className="engagements-pre">{entry.message}</Text>}
                      <Text type="supporting" color="secondary">
                        <CheckTimestamp value={entry.recordedAt} />
                      </Text>
                    </VStack>
                  }
                />
              ))}
            </List>
          ) : (
            <Text as="p" color="secondary">No replies recorded yet.</Text>
          )}

          {thread.nextBefore && (
            <Button
              label="Load older replies"
              variant="secondary"
              size="sm"
              className="engagements-touch-action"
              isLoading={loadingMore}
              onClick={() => void loadOlderReplies()}
            />
          )}

          {replyError && <Banner status="error" role="alert" title={replyError} />}
          {resolveError && <Banner status="error" role="alert" title={resolveError} />}

          {isActiveEngagement && !thread.resolved && access.role === "operator" && !replyRetired && (
            <form onSubmit={(event) => void submitReply(event)}>
              <VStack gap={3} className="engagements-form-section">
                <TextArea
                  label="Operator response"
                  description="Up to 2,000 characters."
                  value={replyNote}
                  onChange={setReplyNote}
                  isRequired
                  isDisabled={replyBusy}
                  rows={3}
                />
                <Button
                  type="submit"
                  label="Send response"
                  variant="primary"
                  className="engagements-touch-action"
                  isLoading={replyBusy}
                  isDisabled={!isValidFeedbackText(replyNote)}
                />
              </VStack>
            </form>
          )}

          {isActiveEngagement && !thread.resolved && access.role === "reviewer" && !resolveRetired && (
            <form onSubmit={(event) => void submitResolution(event)}>
              <VStack gap={3} className="engagements-form-section">
                <TextArea
                  label="Resolution note"
                  description="Optional closing note (up to 2,000 characters)."
                  value={resolutionNote}
                  onChange={setResolutionNote}
                  isOptional
                  isDisabled={resolveBusy}
                  rows={2}
                />
                <Button
                  type="submit"
                  label="Resolve follow-up"
                  variant="primary"
                  className="engagements-touch-action"
                  isLoading={resolveBusy}
                  isDisabled={!resolutionNoteValid}
                />
              </VStack>
            </form>
          )}
        </>
      )}
    </VStack>
  );
}
