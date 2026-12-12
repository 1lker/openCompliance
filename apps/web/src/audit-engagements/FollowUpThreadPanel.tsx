import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { formatBytes, listDocuments, type EvidenceDocument } from "../evidence-documents/transport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { CheckTimestamp } from "../WorkspaceOverview";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { FeedbackKindText } from "./FeedbackKindText";
import {
  auditFeedbackAttachmentHref,
  formatSelectionLabel,
  isValidFeedbackText,
  roleLabel,
  type SelectionTitles,
} from "./helpers";
import { FeedbackAuthor } from "./EngagementFeedbackSection";
import { recordAuditEngagementFeedback } from "./transport";
import {
  EngagementApiError,
  type AuditEngagement,
  type AuditFeedbackEvent,
  type FeedbackSelection,
  type FollowUpTurnState,
} from "./types";
import { useFollowUpThread } from "./useEngagementFeedback";
import { useStableRequestId } from "./useStableRequestId";

const NO_ATTACHMENT_VALUE = "__none__";

export function FollowUpTurnStateText({ state }: { state: FollowUpTurnState }) {
  if (state === "resolved") return <LifecycleText kind="follow_up" state="resolved" />;
  if (state === "waiting_on_reviewer") {
    return <LifecycleText kind="follow_up" state="responded" detail="Waiting on reviewer" />;
  }
  return <LifecycleText kind="follow_up" state="open" detail="Waiting on operator" />;
}

export function FeedbackAttachments({
  engagementId,
  entry,
}: {
  engagementId: string;
  entry: AuditFeedbackEvent;
}) {
  const reference = entry.sourceReference?.trim();
  const attachment = entry.attachment;
  if (!reference && !attachment) return null;

  const isHttpsLink = Boolean(reference && /^https:\/\//i.test(reference));
  return (
    <TightStack>
      {reference && (
        <Text type="supporting" color="secondary">
          Reference:{" "}
          {isHttpsLink ? (
            <Link href={reference} target="_blank" rel="noopener noreferrer" hasUnderline>
              {reference}
            </Link>
          ) : (
            <Code>{reference}</Code>
          )}
        </Text>
      )}
      {attachment && (
        attachment.tombstonedAt ? (
          <Text type="supporting" color="secondary">
            Attached document tombstoned under retention.
          </Text>
        ) : attachment.redactionMissing ? (
          <Text type="supporting" color="secondary">
            Restricted attachment (redaction pending).
          </Text>
        ) : (
          <Text type="supporting" color="secondary">
            Attachment:{" "}
            <Link href={auditFeedbackAttachmentHref(engagementId, entry.id)} download hasUnderline>
              {attachment.title} · {attachment.fileName} ({formatBytes(attachment.sizeBytes)})
            </Link>
            {attachment.redacted ? " · Redacted copy" : ""}
          </Text>
        )
      )}
    </TightStack>
  );
}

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
  const [sourceReference, setSourceReference] = useState("");
  const [selectedAttachmentKey, setSelectedAttachmentKey] = useState(NO_ATTACHMENT_VALUE);
  const [attachableDocs, setAttachableDocs] = useState<EvidenceDocument[]>([]);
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
      setSourceReference("");
      setSelectedAttachmentKey(NO_ATTACHMENT_VALUE);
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

  useEffect(() => {
    if (access.role !== "operator" || !isActiveEngagement || thread?.resolved) {
      return undefined;
    }
    const controller = new AbortController();
    void listDocuments({ search: "", classification: null }, null, controller.signal).then(
      (page) => {
        if (controller.signal.aborted || !sameMemberScope(page.access, access)) return;
        setAttachableDocs(page.documents.filter((doc) => !doc.currentVersion.tombstonedAt));
      },
      () => {
        // Optional picker: operators can still post responses and references if documents fail to load.
      },
    );
    return () => controller.abort();
  }, [access, isActiveEngagement, thread?.resolved]);

  const selectedAttachment = useMemo(() => {
    if (selectedAttachmentKey === NO_ATTACHMENT_VALUE) return undefined;
    const match = attachableDocs.find(
      (doc) => `${doc.id}:${doc.currentVersion.version}` === selectedAttachmentKey,
    );
    if (!match) return undefined;
    return { documentId: match.id, version: match.currentVersion.version };
  }, [attachableDocs, selectedAttachmentKey]);

  const replyKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId: engagement.id,
        action: "response",
        followUpId,
        note: replyNote.trim(),
        sourceReference: sourceReference.trim() || null,
        attachment: selectedAttachment ?? null,
      }),
    [access.memberId, access.workspaceId, engagement.id, followUpId, replyNote, selectedAttachment, sourceReference],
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
      const trimmedRef = sourceReference.trim();
      await recordAuditEngagementFeedback(
        engagement.id,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "response",
          followUpId,
          note: replyNote.trim(),
          ...(trimmedRef ? { sourceReference: trimmedRef } : {}),
          ...(selectedAttachment ? { attachment: selectedAttachment } : {}),
        },
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      replyToken.rotateRequestId();
      setReplyNote("");
      setSourceReference("");
      setSelectedAttachmentKey(NO_ATTACHMENT_VALUE);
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
      } else if (failure instanceof EngagementApiError && failure.code === "invalid_source_reference") {
        replyToken.rotateRequestId();
        setReplyError("Supporting reference must be an HTTPS URL or a plain reference identifier.");
      } else if (failure instanceof EngagementApiError && failure.code === "evidence_tombstoned") {
        replyToken.rotateRequestId();
        setReplyError("The selected evidence document was tombstoned and cannot be attached.");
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
  const threadTurnState: FollowUpTurnState | undefined = thread
    ? (thread.turnState
      ?? (thread.resolved
        ? "resolved"
        : thread.answered || thread.entries.some((entry) => entry.kind === "response")
          ? "waiting_on_reviewer"
          : "waiting_on_operator"))
    : undefined;
  const chronologicalEntries = useMemo(
    () => (thread ? [...thread.entries].reverse() : []),
    [thread],
  );
  const attachmentOptions = useMemo(
    () => [
      { value: NO_ATTACHMENT_VALUE, label: "No attachment" },
      ...attachableDocs.map((doc) => ({
        value: `${doc.id}:${doc.currentVersion.version}`,
        label: `${doc.title} (v${doc.currentVersion.version} · ${doc.currentVersion.fileName})`,
      })),
    ],
    [attachableDocs],
  );

  return (
    <Region
      title="Follow-up thread"
      headingId="engagement-thread-heading"
      level={headingLevel}
      isFocusTarget
      meta={threadTurnState && <FollowUpTurnStateText state={threadTurnState} />}
      actions={<Button label="Back to feedback" variant="ghost" onClick={onClose} />}
    >
      <ContentStack>
        {loading && <RegionSkeleton label="Loading follow-up thread" rows={3} />}

        {notFound && (
          <EmptyState
            title="Follow-up thread unavailable"
            description="This follow-up could not be found in the current engagement."
            headingLevel={3}
            isCompact
            actions={<Button label="Back to reviewer feedback" variant="secondary" onClick={onClose} />}
          />
        )}

        {error && (
          <PageFailure
            kind="load"
            title={error}
            onRetry={refreshThread}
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

            {thread.nextBefore && (
              <Actions stretchBelow="narrow">
                <Button
                  label="Load earlier replies"
                  variant="secondary"
                  isLoading={loadingMore}
                  onClick={() => void loadOlderReplies()}
                />
              </Actions>
            )}

            {chronologicalEntries.length > 0 ? (
              <Rows aria-label="Follow-up replies">
                {chronologicalEntries.map((entry) => (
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
                        <FeedbackAttachments engagementId={engagement.id} entry={entry} />
                      </TightStack>
                    }
                  />
                ))}
              </Rows>
            ) : (
              <Text as="p" color="secondary">No replies recorded yet.</Text>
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
                  <TextInput
                    label="Supporting reference"
                    description="HTTPS link or ticket reference."
                    placeholder="https://... or CHG-102"
                    value={sourceReference}
                    onChange={setSourceReference}
                    isOptional
                    isDisabled={replyBusy}
                  />
                  {attachableDocs.length > 0 && (
                    <Selector
                      label="Attach evidence document"
                      value={selectedAttachmentKey}
                      onChange={(next) => setSelectedAttachmentKey(next ?? NO_ATTACHMENT_VALUE)}
                      options={attachmentOptions}
                      isOptional
                      isDisabled={replyBusy}
                    />
                  )}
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
