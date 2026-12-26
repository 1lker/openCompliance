import { BackLink } from "../ui/layout/BackLink";
import { translate } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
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
import { reachesSection } from "../workspace-session/capabilities";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, isRecordLevelForbiddenError, type ApiError } from "../shared/apiError";
import { SEARCH_DEBOUNCE_MS, TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { CheckTimestamp } from "../WorkspaceOverview";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { ReferenceText } from "../ui/ReferenceText";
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
import { EmptyState as OcEmptyState } from "../ui/states";
import { useUnsavedText } from "../ui/overlay/useUnsavedText";

const NO_ATTACHMENT_VALUE = "__none__";

export function FollowUpTurnStateText({ state }: { state: FollowUpTurnState }) {
  const { t: auditT } = useTranslation("audit-engagements");
  if (state === "resolved") return <LifecycleText kind="follow_up" state="resolved" />;
  if (state === "waiting_on_reviewer") {
    return <LifecycleText kind="follow_up" state="responded" detail={auditT("waitingOnReviewer")} />;
  }
  return <LifecycleText kind="follow_up" state="open" detail={auditT("waitingOnOperator")} />;
}

export function FeedbackAttachments({
  engagementId,
  entry,
}: {
  engagementId: string;
  entry: AuditFeedbackEvent;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const reference = entry.sourceReference?.trim();
  const attachment = entry.attachment;
  if (!reference && !attachment) return null;

  return (
    <TightStack>
      {reference && (
        <Text type="supporting" color="secondary">{auditT("reference")}{" "}
          <ReferenceText value={reference} type="supporting" plain={<Code>{reference}</Code>} />
        </Text>
      )}
      {attachment && (
        attachment.withdrawn ? (
          <Text type="supporting" color="secondary">{auditT("attachedDocumentAccessWithdrawn")}</Text>
        ) : attachment.tombstonedAt ? (
          <Text type="supporting" color="secondary">{auditT("attachedDocumentTombstonedUnderRetention")}</Text>
        ) : attachment.redactionMissing ? (
          <Text type="supporting" color="secondary">{auditT("restrictedAttachmentRedactionPending")}</Text>
        ) : (
          <Text type="supporting" color="secondary">{auditT("attachment")}{" "}
            <Link href={auditFeedbackAttachmentHref(engagementId, entry.id)} download color="inherit">
              {attachment.title} · {attachment.fileName} ({formatBytes(attachment.sizeBytes)})
            </Link>
            {attachment.redacted ? auditT("redactedCopy2") : ""}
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
  onEntriesShown,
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
  /** The IDs of the entries the thread shows, empty until it has loaded, so that the list beneath can leave them out. */
  onEntriesShown: (entryIds: ReadonlySet<string>) => void;
  onInspectSelection: (selection: FeedbackSelection) => void;
  onFeedbackCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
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

  useEffect(() => {
    onEntriesShown(new Set(thread ? [thread.followUp.id, ...thread.entries.map((entry) => entry.id)] : []));
    return () => onEntriesShown(new Set());
  }, [onEntriesShown, thread]);

  const [replyNote, setReplyNote] = useState("");
  const [sourceReference, setSourceReference] = useState("");
  const [selectedAttachmentKey, setSelectedAttachmentKey] = useState(NO_ATTACHMENT_VALUE);
  const [selectedDoc, setSelectedDoc] = useState<EvidenceDocument | null>(null);
  const [attachableDocs, setAttachableDocs] = useState<EvidenceDocument[]>([]);
  const [docSearch, setDocSearch] = useState("");
  const [committedDocSearch, setCommittedDocSearch] = useState("");
  const [docNextBefore, setDocNextBefore] = useState<string | null>(null);
  const [loadingMoreDocs, setLoadingMoreDocs] = useState(false);
  const [docsError, setDocsError] = useState("");
  const [docsReloadKey, setDocsReloadKey] = useState(0);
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
      setSelectedDoc(null);
      setDocSearch("");
      setCommittedDocSearch("");
      setDocsError("");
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
    const trimmed = docSearch.trim();
    if (trimmed === committedDocSearch) return undefined;
    const timer = window.setTimeout(() => setCommittedDocSearch(trimmed), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [committedDocSearch, docSearch]);

  const docsControllerRef = useRef<AbortController | null>(null);
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;

  useEffect(() => {
    if (!reachesSection(access, "evidenceDocuments") || !isActiveEngagement || thread?.resolved) {
      return undefined;
    }
    docsControllerRef.current?.abort();
    const controller = new AbortController();
    docsControllerRef.current = controller;
    setDocsError("");
    void listDocuments(
      { search: committedDocSearch, classification: null },
      null,
      withRequestTimeout(controller.signal),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (!sameMemberScope(page.access, access)) {
          onAuthFailureRef.current();
          return;
        }
        setAttachableDocs(page.documents.filter((doc) => !doc.currentVersion.tombstonedAt));
        setDocNextBefore(page.nextBefore ?? null);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailureRef.current(failure);
          return;
        }
        setDocsError(translate("couldNotLoadEvidenceDocumentsYouCanStillSend"));
      },
    );
    return () => controller.abort();
  }, [access, committedDocSearch, docsReloadKey, isActiveEngagement, thread?.resolved]);

  async function loadMoreDocs() {
    if (!docNextBefore || loadingMoreDocs) return;
    setLoadingMoreDocs(true);
    setDocsError("");
    const controller = new AbortController();
    docsControllerRef.current = controller;
    try {
      const page = await listDocuments(
        { search: committedDocSearch, classification: null },
        docNextBefore,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      if (!sameMemberScope(page.access, access)) {
        onAuthFailureRef.current();
        return;
      }
      setAttachableDocs((prev) => {
        const seen = new Set(prev.map((doc) => doc.id));
        const extra = page.documents.filter((doc) => !doc.currentVersion.tombstonedAt && !seen.has(doc.id));
        return [...prev, ...extra];
      });
      setDocNextBefore(page.nextBefore ?? null);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailureRef.current(failure);
        return;
      }
      setDocsError(auditT("couldNotLoadAdditionalEvidenceDocuments"));
    } finally {
      if (!controller.signal.aborted) setLoadingMoreDocs(false);
    }
  }

  const allKnownDocs = useMemo(() => {
    if (!selectedDoc || attachableDocs.some((doc) => doc.id === selectedDoc.id)) return attachableDocs;
    return [selectedDoc, ...attachableDocs];
  }, [attachableDocs, selectedDoc]);

  const selectedAttachment = useMemo(() => {
    if (selectedAttachmentKey === NO_ATTACHMENT_VALUE) return undefined;
    const match = allKnownDocs.find(
      (doc) => `${doc.id}:${doc.currentVersion.version}` === selectedAttachmentKey,
    );
    if (!match) return undefined;
    return { documentId: match.id, version: match.currentVersion.version };
  }, [allKnownDocs, selectedAttachmentKey]);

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
      setSelectedDoc(null);
      setReplyRetired(true);
      toast.done(auditT("responseSent"));
      onFeedbackCommitted();
      refreshThread();
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isRecordLevelForbiddenError(failure)) {
        setReplyError(
          failure.code === "audit_record_withdrawn"
            ? auditT("accessToThisRecordHasBeenWithdrawn")
            : auditT("thisEngagementRequiresARedactedCopyBeforeReplying"),
        );
        return;
      }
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
        setReplyError(auditT("thisFollowUpWasAlreadyResolved"));
        refreshThread();
      } else if (failure instanceof EngagementApiError && failure.code === "engagement_completed") {
        replyToken.rotateRequestId();
        completedLocallyRef.current = true;
        setCompletedLocally(true);
        setReplyError(auditT("thisEngagementIsCompletedSoRepliesAreClosed"));
        onFeedbackCommitted();
        onEngagementMissing();
      } else if (failure instanceof EngagementApiError && failure.code === "invalid_source_reference") {
        replyToken.rotateRequestId();
        setReplyError(auditT("supportingReferenceMustBeAnHTTPSURLOrA"));
      } else if (failure instanceof EngagementApiError && failure.code === "evidence_tombstoned") {
        replyToken.rotateRequestId();
        setReplyError(auditT("theSelectedEvidenceDocumentWasTombstonedAndCannotBe"));
      } else if (failure instanceof EngagementApiError && failure.code === "request_id_reused") {
        replyToken.rotateRequestId();
        setReplyError(auditT("thisRequestIDConflictedWithAPriorReplySubmit"));
      } else {
        setReplyError(auditT("couldNotPostResponseTryAgain"));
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
      toast.done(auditT("followUpResolved2"));
      onFeedbackCommitted();
      refreshThread();
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isRecordLevelForbiddenError(failure)) {
        setResolveError(
          failure.code === "audit_record_withdrawn"
            ? auditT("accessToThisRecordHasBeenWithdrawn")
            : auditT("thisEngagementRequiresARedactedCopyBeforeResolvingThis"),
        );
        return;
      }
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
        setResolveError(auditT("thisFollowUpWasAlreadyResolved"));
        refreshThread();
      } else if (failure instanceof EngagementApiError && failure.code === "engagement_completed") {
        resolveToken.rotateRequestId();
        completedLocallyRef.current = true;
        setCompletedLocally(true);
        setResolveError(auditT("thisEngagementIsCompletedSoRepliesAreClosed"));
        onFeedbackCommitted();
        onEngagementMissing();
      } else if (failure instanceof EngagementApiError && failure.code === "request_id_reused") {
        resolveToken.rotateRequestId();
        setResolveError(auditT("thisRequestIDConflictedWithAPriorSubmissionSubmit"));
      } else {
        setResolveError(auditT("couldNotResolveFollowUpTryAgain"));
      }
    } finally {
      resolvePending.current = false;
      if (!signal.aborted) setResolveBusy(false);
    }
  }

  const unsaved = useUnsavedText(
    isActiveEngagement && !thread?.resolved && Boolean(replyNote.trim() || sourceReference.trim() || resolutionNote.trim()),
    auditT("followUpThread"),
    { isSaving: replyBusy || resolveBusy },
  );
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
      { value: NO_ATTACHMENT_VALUE, label: auditT("noAttachment") },
      ...allKnownDocs.map((doc) => ({
        value: `${doc.id}:${doc.currentVersion.version}`,
        label: `${doc.title} (v${doc.currentVersion.version} · ${doc.currentVersion.fileName})`,
      })),
    ],
    [auditT, allKnownDocs],
  );

  return (
    <Region
      title={auditT("followUpThread")}
      headingId="engagement-thread-heading"
      level={headingLevel}
      isFocusTarget
      meta={threadTurnState && <FollowUpTurnStateText state={threadTurnState} />}
      actions={<BackLink label={auditT("backToFeedback")} variant="ghost" onClick={() => unsaved.guard(onClose)} />}
    >
      {unsaved.dialog}
      <ContentStack>
        {loading && <RegionSkeleton label={auditT("loadingFollowUpThread")} rows={3} />}

        {notFound && (
          <EmptyState
            title={auditT("followUpThreadUnavailable")}
            description={auditT("thisFollowUpCouldNotBeFoundInThe")}
            headingLevel={3}
            isCompact
            actions={<BackLink label={auditT("backToReviewerFeedback")} variant="secondary" onClick={() => unsaved.guard(onClose)} />}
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
                  secondary={[
                    roleLabel(thread.followUp.authorRole),
                    <CheckTimestamp key="recorded" value={thread.followUp.recordedAt} />,
                  ]}
                />
                {thread.followUp.message && <WrittenText as="p">{thread.followUp.message}</WrittenText>}
              </TightStack>
              <Button
                label={auditT("inspectFollowUpItemLabel", { followUpItemLabel })}
                variant="ghost"
                onClick={() => unsaved.guard(() => onInspectSelection(thread.followUp.selection))}
              >{auditT("inspect")}</Button>
            </InlineRow>

            {thread.nextBefore && (
              <Actions stretchBelow="narrow">
                <Button
                  label={auditT("loadEarlierReplies")}
                  variant="secondary"
                  isLoading={loadingMore}
                  onClick={() => void loadOlderReplies()}
                />
              </Actions>
            )}

            {chronologicalEntries.length > 0 ? (
              <Rows aria-label={auditT("followUpReplies")}>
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
                          secondary={[
                            roleLabel(entry.authorRole),
                            <CheckTimestamp key="recorded" value={entry.recordedAt} />,
                          ]}
                        />
                        {entry.message && <WrittenText>{entry.message}</WrittenText>}
                        <FeedbackAttachments engagementId={engagement.id} entry={entry} />
                      </TightStack>
                    }
                  />
                ))}
              </Rows>
            ) : (
              <OcEmptyState variant="first-use">{auditT("noRepliesRecordedYet")}</OcEmptyState>
            )}

            {replyError && <Banner status="error" role="alert" title={replyError} />}
            {resolveError && <Banner status="error" role="alert" title={resolveError} />}

            {!isActiveEngagement && !thread.resolved && !replyError && !resolveError && (
              <Text as="p" color="secondary">
                {isRevoked
                  ? auditT("thisEngagementIsRevokedFollowUpRepliesAreClosed")
                  : auditT("thisEngagementIsCompletedFollowUpRepliesAreClosed")}
              </Text>
            )}

            {isActiveEngagement && !thread.resolved && access.role === "operator" && !replyRetired && (
              <form onSubmit={(event) => void submitReply(event)}>
                <FormLayout defaultOptionality="required">
                  <TextArea
                    label={auditT("operatorResponse")}
                    value={replyNote}
                    onChange={setReplyNote}
                    maxLength={TEXT_MAX}
                    isRequired
                    isDisabled={replyBusy}
                    rows={3}
                  />
                  <TextInput
                    label={auditT("supportingReference")}
                    labelTooltip={auditT("httpsLinkOrTicketReference")}
                    placeholder={auditT("httpsOrCHG102")}
                    value={sourceReference}
                    onChange={setSourceReference}
                    isOptional
                    isDisabled={replyBusy}
                  />
                  {docsError && (
                    <PageFailure
                      kind="load"
                      title={docsError}
                      onRetry={() => setDocsReloadKey((value) => value + 1)}
                    />
                  )}
                  {(docNextBefore !== null || docSearch.length > 0) && (
                    <TextInput
                      label={auditT("searchEvidenceDocuments")}
                      type="search"
                      placeholder={auditT("filterDocumentsByTitle")}
                      value={docSearch}
                      onChange={setDocSearch}
                      hasClear
                      isOptional
                      isDisabled={replyBusy}
                    />
                  )}
                  {(allKnownDocs.length > 0 || committedDocSearch.length > 0) && (
                    <Selector
                      label={auditT("attachEvidenceDocument")}
                      value={selectedAttachmentKey}
                      onChange={(next) => {
                        const key = next ?? NO_ATTACHMENT_VALUE;
                        setSelectedAttachmentKey(key);
                        setSelectedDoc(
                          key === NO_ATTACHMENT_VALUE
                            ? null
                            : (allKnownDocs.find((doc) => `${doc.id}:${doc.currentVersion.version}` === key) ?? null),
                        );
                      }}
                      options={attachmentOptions}
                      isOptional
                      isDisabled={replyBusy}
                    />
                  )}
                  {docNextBefore !== null && (
                    <Actions stretchBelow="narrow">
                      <Button
                        label={auditT("loadMoreDocuments")}
                        variant="ghost"
                        isLoading={loadingMoreDocs}
                        isDisabled={replyBusy}
                        onClick={() => void loadMoreDocs()}
                      />
                    </Actions>
                  )}
                  <Actions stretchBelow="narrow">
                    <Button
                      type="submit"
                      label={auditT("sendResponse")}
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
                    label={auditT("resolutionNote")}
                    value={resolutionNote}
                    onChange={setResolutionNote}
                    maxLength={TEXT_MAX}
                    isOptional
                    isDisabled={resolveBusy}
                    rows={2}
                  />
                  <Actions stretchBelow="narrow">
                    <Button
                      type="submit"
                      label={auditT("resolveFollowUp")}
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
