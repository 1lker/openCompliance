import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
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
  const narrow = useIsNarrow();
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
      <VStack gap={4}>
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
            <HStack gap={2} justify="between" vAlign="start" wrap="wrap">
              <VStack gap={1.5}>
                <Text type="body">{followUpItemLabel}</Text>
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
              </VStack>
              <Button
                label={`Inspect ${followUpItemLabel}`}
                variant="ghost"
                onClick={() => onInspectSelection(thread.followUp.selection)}
              >
                Inspect
              </Button>
            </HStack>

            <Divider />

            {thread.entries.length > 0 ? (
              <List hasDividers edge="flush" aria-label="Follow-up replies">
                {thread.entries.map((entry) => (
                  <ListItem
                    key={entry.id}
                    align="start"
                    label={<FeedbackKindText kind={entry.kind} disposition={entry.disposition} />}
                    description={
                      <VStack gap={1.5}>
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
                      </VStack>
                    }
                  />
                ))}
              </List>
            ) : (
              <Text as="p" color="secondary">No replies recorded yet.</Text>
            )}

            {thread.nextBefore && (
              <VStack hAlign={narrow ? "stretch" : "start"}>
                <Button
                  label="Load older replies"
                  variant="secondary"
                  width={narrow ? "100%" : undefined}
                  isLoading={loadingMore}
                  onClick={() => void loadOlderReplies()}
                />
              </VStack>
            )}

            {replyError && <Banner status="error" role="alert" title={replyError} />}
            {resolveError && <Banner status="error" role="alert" title={resolveError} />}

            {isActiveEngagement && !thread.resolved && access.role === "operator" && !replyRetired && (
              <form onSubmit={(event) => void submitReply(event)}>
                <FormLayout defaultOptionality="required">
                  <TextArea
                    label="Operator response"
                    description="Up to 2,000 characters."
                    value={replyNote}
                    onChange={setReplyNote}
                    isRequired
                    isDisabled={replyBusy}
                    rows={3}
                  />
                  <VStack hAlign={narrow ? "stretch" : "start"}>
                    <Button
                      type="submit"
                      label="Send response"
                      variant="secondary"
                      width={narrow ? "100%" : undefined}
                      isLoading={replyBusy}
                      isDisabled={!isValidFeedbackText(replyNote)}
                    />
                  </VStack>
                </FormLayout>
              </form>
            )}

            {isActiveEngagement && !thread.resolved && access.role === "reviewer" && !resolveRetired && (
              <form onSubmit={(event) => void submitResolution(event)}>
                <FormLayout defaultOptionality="required">
                  <TextArea
                    label="Resolution note"
                    description="Up to 2,000 characters."
                    value={resolutionNote}
                    onChange={setResolutionNote}
                    isOptional
                    isDisabled={resolveBusy}
                    rows={2}
                  />
                  <VStack hAlign={narrow ? "stretch" : "start"}>
                    <Button
                      type="submit"
                      label="Resolve follow-up"
                      variant="secondary"
                      width={narrow ? "100%" : undefined}
                      isLoading={resolveBusy}
                      isDisabled={!resolutionNoteValid}
                    />
                  </VStack>
                </FormLayout>
              </form>
            )}
          </>
        )}
      </VStack>
    </Region>
  );
}
