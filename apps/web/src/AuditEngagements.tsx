import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Layout, LayoutContent } from "@astryxdesign/core/Layout";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { CheckTimestamp } from "./WorkspaceOverview";
import { useOwnPageHeader } from "./routes/workspaceRouteContext";
import { useActionToast } from "./ui/feedback";
import { CreateEngagementDrawer } from "./audit-engagements/CreateEngagementForm";
import { EngagementDetailSheet } from "./audit-engagements/EngagementDetailSheet";
import { EngagementList } from "./audit-engagements/EngagementList";
import { EngagementPeek } from "./audit-engagements/EngagementPeek";
import { EngagementRecordPending, EngagementsSkeleton } from "./audit-engagements/EngagementsSkeleton";
import { ReviewerStartList } from "./audit-engagements/ReviewerStartList";
import { buildEngagementsSearch, isRecord, parseEngagementParams } from "./audit-engagements/helpers";
import type { AuditEngagement, AuditEngagementsProps, AuditSelection } from "./audit-engagements/types";
import { useAuditEngagements } from "./audit-engagements/useAuditEngagements";
import "./audit-engagements/audit-engagements.css";

export type { AuditEngagementsProps };

/** The page header's create action; focus returns to it when the create drawer closes. */
export const CREATE_ENGAGEMENT_BUTTON_ID = "create-audit-engagement";

const PEEK_PUSHED_STATE_KEY = "engagementPeekPushedAfter";

function readPeekPushedAfter(): string | undefined {
  const state: unknown = window.history.state;
  if (!isRecord(state) || typeof state[PEEK_PUSHED_STATE_KEY] !== "string") return undefined;
  return state[PEEK_PUSHED_STATE_KEY];
}

function markPeekPushedAfter(afterKey: string) {
  const current = isRecord(window.history.state) ? window.history.state : {};
  window.history.replaceState(
    { ...current, [PEEK_PUSHED_STATE_KEY]: afterKey },
    "",
    `${window.location.pathname}${window.location.search}`,
  );
}

export default function AuditEngagements({
  access,
  search,
  verifyingNavigation = false,
  createRequested = false,
  onCreateRequestHandled,
  onNavigateSearch,
  onAccessChange,
}: AuditEngagementsProps & { createRequested?: boolean; onCreateRequestHandled?: () => void }) {
  const {
    engagementId: requestedEngagementId,
    peekId: requestedPeekId,
    after: requestedAfter,
    item: requestedItem,
    followUpId: requestedFollowUpId,
  } = useMemo(() => parseEngagementParams(search), [search]);

  const toast = useActionToast();
  const [creating, setCreating] = useState(false);
  const [detailRefreshNonce, setDetailRefreshNonce] = useState(0);
  const [focusDetailOnLoad, setFocusDetailOnLoad] = useState(false);
  const [sampleFocusSearch, setSampleFocusSearch] = useState<string>();

  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const focusedRecordIdRef = useRef<string | undefined>(undefined);
  const pendingPeekPushRef = useRef<{ peekId: string; afterKey: string } | undefined>(undefined);
  const closingPeekRef = useRef<string | undefined>(undefined);

  const handleAfterChange = useCallback((nextAfter?: string) => {
    onNavigateSearch(
      buildEngagementsSearch({ after: nextAfter, peekId: requestedPeekId }),
      { replace: true, settled: true },
    );
  }, [onNavigateSearch, requestedPeekId]);

  const {
    engagements,
    page,
    hasMore,
    loadedAt,
    loading,
    loadingPage,
    stale,
    unavailableForRole,
    errorMessage,
    reloadEngagements,
    retryEngagements,
    prependEngagement,
    removeStaleEngagement,
    goToPage,
    handleAuthFailure,
  } = useAuditEngagements({
    access,
    verifyingNavigation,
    enabled: !requestedEngagementId,
    urlAfter: requestedAfter,
    onAfterChange: handleAfterChange,
    onAccessChange,
  });

  useLayoutEffect(() => {
    closingPeekRef.current = undefined;
    const pending = pendingPeekPushRef.current;
    if (!requestedPeekId || !pending || pending.peekId !== requestedPeekId) return;
    if (new URLSearchParams(window.location.search).get("peek") !== requestedPeekId) return;
    pendingPeekPushRef.current = undefined;
    markPeekPushedAfter(pending.afterKey);
  }, [requestedAfter, requestedPeekId]);

  useEffect(() => {
    setCreating(false);
    focusedRecordIdRef.current = undefined;
  }, [access.memberId, access.role, access.workspaceId]);

  useEffect(() => {
    if (!createRequested) return;
    onCreateRequestHandled?.();
    if (access.role === "operator") setCreating(true);
  }, [access.role, createRequested, onCreateRequestHandled]);

  // A reviewer with one engagement lands directly on its record page; with several (or on a later page), on the start list.
  const autoOpenedReviewerId = access.role === "reviewer" && !requestedEngagementId && !verifyingNavigation && !loading
    && page === 1 && !hasMore && engagements.length === 1
    ? engagements[0]?.id
    : undefined;
  const recordEngagementId = requestedEngagementId ?? autoOpenedReviewerId;

  useOwnPageHeader(Boolean(recordEngagementId) && !unavailableForRole && access.role !== "tester");

  useEffect(() => {
    if (
      !verifyingNavigation
      && recordEngagementId
      && focusedRecordIdRef.current !== recordEngagementId
    ) {
      focusedRecordIdRef.current = recordEngagementId;
      setFocusDetailOnLoad(true);
    } else if (!recordEngagementId) {
      focusedRecordIdRef.current = undefined;
    }
  }, [recordEngagementId, verifyingNavigation]);

  const handleHeadingFocused = useCallback(() => setFocusDetailOnLoad(false), []);
  const handleSelectedEvidenceFocused = useCallback(() => setSampleFocusSearch(undefined), []);

  function selectItem(selection?: AuditSelection, focusEvidence = false) {
    const target = buildEngagementsSearch({
      engagementId: recordEngagementId,
      item: selection,
      followUpId: requestedFollowUpId,
    });
    setSampleFocusSearch(focusEvidence ? target : undefined);
    onNavigateSearch(target, { settled: true });
  }

  if (verifyingNavigation) {
    if (requestedEngagementId && !unavailableForRole && access.role !== "tester") {
      return (
        <Layout
          height="auto"
          contentWidth={960}
          padding={0}
          content={(
            <LayoutContent isScrollable={false}>
              <VStack gap={4} className="engagements-workspace">
                <EngagementRecordPending label="Verifying engagement access" />
              </VStack>
            </LayoutContent>
          )}
        />
      );
    }
    return <EngagementsSkeleton label="Verifying workspace access" />;
  }

  if (access.role === "tester" || unavailableForRole) {
    return (
      <EmptyState
        title="Audit engagements unavailable"
        description="Audit engagements are not available for your current workspace role."
        headingLevel={2}
      />
    );
  }

  if (recordEngagementId) {
    return (
      <Layout
        height="auto"
        contentWidth={960}
        padding={0}
        content={(
          <LayoutContent isScrollable={false}>
            <VStack gap={4} className="engagements-workspace">
              <EngagementDetailSheet
                key={`${access.workspaceId}:${access.memberId}:${access.role}:${recordEngagementId}`}
                access={access}
                engagementId={recordEngagementId}
                requestedItem={requestedItem}
                requestedFollowUpId={requestedFollowUpId}
                detailRefreshNonce={detailRefreshNonce}
                focusHeadingOnLoad={focusDetailOnLoad}
                onHeadingFocused={handleHeadingFocused}
                focusSelectedEvidence={sampleFocusSearch === search}
                onSelectedEvidenceFocused={handleSelectedEvidenceFocused}
                onSelectItem={selectItem}
                onSelectSample={(selection) => selectItem(selection, true)}
                onOpenFollowUp={(followUpId) => {
                  onNavigateSearch(
                    buildEngagementsSearch({
                      engagementId: recordEngagementId,
                      item: requestedItem === "invalid" ? undefined : requestedItem,
                      followUpId,
                    }),
                    { settled: true },
                  );
                }}
                onCloseFollowUp={() => {
                  onNavigateSearch(
                    buildEngagementsSearch({
                      engagementId: recordEngagementId,
                      item: requestedItem === "invalid" ? undefined : requestedItem,
                    }),
                    { replace: true, settled: true },
                  );
                }}
                onRevoked={reloadEngagements}
                onEngagementMissing={() => removeStaleEngagement(recordEngagementId)}
                onAuthFailure={handleAuthFailure}
                headingRef={detailHeadingRef}
              />
            </VStack>
          </LayoutContent>
        )}
      />
    );
  }

  if (loading && engagements.length === 0) {
    return <EngagementsSkeleton />;
  }

  if (errorMessage && engagements.length === 0 && !loadedAt) {
    return (
      <Banner
        status="error"
        role="alert"
        title={errorMessage}
        endContent={<Button label="Retry" variant="secondary" onClick={retryEngagements} />}
      />
    );
  }

  const emptyState = (
    <EmptyState
      title={access.role === "operator" ? "No audit engagements yet" : "No audits yet"}
      description={
        access.role === "operator"
          ? "Create an engagement with the records the audit team reviews, then invite the team and release it."
          : "An operator of this workspace invites you to an audit here. It appears with its audit period, your access dates and what needs your review."
      }
      headingLevel={2}
    />
  );

  const createDrawer = access.role === "operator" && (
    <CreateEngagementDrawer
      isOpen={creating}
      access={access}
      onCreated={(created) => {
        setCreating(false);
        prependEngagement(created);
        toast.done("Engagement created");
        onNavigateSearch(buildEngagementsSearch({ engagementId: created.id }));
        reloadEngagements();
        setDetailRefreshNonce((value) => value + 1);
      }}
      onCancel={() => {
        setCreating(false);
        window.requestAnimationFrame(() => document.getElementById(CREATE_ENGAGEMENT_BUTTON_ID)?.focus());
      }}
      onAuthFailure={handleAuthFailure}
    />
  );

  if (access.role === "reviewer" && (engagements.length > 1 || page > 1 || hasMore)) {
    return (
      <VStack gap={4} className="engagements-workspace">
        {stale && loadedAt && (
          <Banner
            status="warning"
            role="status"
            title="Engagements list could not be refreshed"
            description={<>Showing results loaded at <CheckTimestamp value={loadedAt} />.</>}
            endContent={<Button label="Retry" variant="secondary" onClick={retryEngagements} />}
          />
        )}
        {errorMessage && (
          <Banner
            status="error"
            role="alert"
            title={errorMessage}
            endContent={<Button label="Retry" variant="secondary" onClick={retryEngagements} />}
          />
        )}
        <ReviewerStartList
          engagements={engagements}
          page={page}
          hasMore={hasMore}
          loadingPage={loadingPage}
          onPageChange={goToPage}
        />
      </VStack>
    );
  }

  const peekSummary = requestedPeekId
    ? engagements.find((candidate) => candidate.id === requestedPeekId)
    : undefined;

  function openPeek(engagement: AuditEngagement) {
    const replacing = Boolean(requestedPeekId);
    const afterKey = requestedAfter ?? "";
    if (!replacing || readPeekPushedAfter() === afterKey) {
      pendingPeekPushRef.current = { peekId: engagement.id, afterKey };
    } else {
      pendingPeekPushRef.current = undefined;
    }
    onNavigateSearch(
      buildEngagementsSearch({ after: requestedAfter, peekId: engagement.id }),
      { replace: replacing, settled: true },
    );
  }

  function closePeek() {
    if (!requestedPeekId || closingPeekRef.current === requestedPeekId) return;
    closingPeekRef.current = requestedPeekId;
    const afterKey = requestedAfter ?? "";
    const pushedInApp = readPeekPushedAfter() === afterKey
      || (pendingPeekPushRef.current?.peekId === requestedPeekId
        && pendingPeekPushRef.current.afterKey === afterKey);
    pendingPeekPushRef.current = undefined;
    const target = buildEngagementsSearch({ after: requestedAfter });
    if (pushedInApp) {
      onNavigateSearch(target, { back: true, settled: true });
    } else {
      onNavigateSearch(target, { replace: true, settled: true });
    }
  }

  return (
    <VStack gap={4} className="engagements-workspace">
      {stale && loadedAt && (
        <Banner
          status="warning"
          role="status"
          title="Engagements list could not be refreshed"
          description={<>Showing results loaded at <CheckTimestamp value={loadedAt} />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={retryEngagements} />}
        />
      )}

      {errorMessage && (
        <Banner
          status="error"
          role="alert"
          title={errorMessage}
          endContent={<Button label="Retry" variant="secondary" onClick={retryEngagements} />}
        />
      )}

      {engagements.length === 0 && page === 1 && !hasMore ? emptyState : (
        <EngagementList
          access={access}
          engagements={engagements}
          activePeekId={requestedPeekId}
          after={requestedAfter}
          page={page}
          hasMore={hasMore}
          loadingPage={loadingPage}
          onPeekEngagement={openPeek}
          onPageChange={goToPage}
        />
      )}

      {requestedPeekId && !creating && (
        <EngagementPeek
          access={access}
          peekId={requestedPeekId}
          summary={peekSummary}
          onClose={closePeek}
          onOpenFullRecord={() => onNavigateSearch(buildEngagementsSearch({ engagementId: requestedPeekId }))}
          onMissing={removeStaleEngagement}
          onAuthFailure={handleAuthFailure}
        />
      )}

      {createDrawer}
    </VStack>
  );
}
