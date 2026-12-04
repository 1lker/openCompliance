import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { CheckTimestamp } from "./WorkspaceOverview";
import { CreateEngagementDrawer } from "./audit-engagements/CreateEngagementForm";
import { EngagementsSkeleton } from "./audit-engagements/EngagementsSkeleton";
import { EngagementDetailSheet } from "./audit-engagements/EngagementDetailSheet";
import { EngagementList } from "./audit-engagements/EngagementList";
import { ReviewerStartList } from "./audit-engagements/ReviewerStartList";
import { buildEngagementsSearch, parseEngagementParams } from "./audit-engagements/helpers";
import type { AuditEngagementsProps, AuditSelection } from "./audit-engagements/types";
import { useAuditEngagements } from "./audit-engagements/useAuditEngagements";
import "./audit-engagements/audit-engagements.css";

export type { AuditEngagementsProps };

/** The page header's create action; focus returns to it when the create drawer closes. */
export const CREATE_ENGAGEMENT_BUTTON_ID = "create-audit-engagement";

export default function AuditEngagements({
  access,
  search,
  verifyingNavigation = false,
  createRequested = false,
  onCreateRequestHandled,
  onNavigateSearch,
  onAccessChange,
}: AuditEngagementsProps & { createRequested?: boolean; onCreateRequestHandled?: () => void }) {
  const { engagementId: requestedEngagementId, item: requestedItem, followUpId: requestedFollowUpId } = useMemo(
    () => parseEngagementParams(search),
    [search],
  );

  const [creating, setCreating] = useState(false);
  const [detailRefreshNonce, setDetailRefreshNonce] = useState(0);
  const [focusDetailOnLoad, setFocusDetailOnLoad] = useState(false);
  const [sampleFocusSearch, setSampleFocusSearch] = useState<string>();

  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const selectedRowButtonRef = useRef<HTMLButtonElement>(null);
  const focusedInitialDetail = useRef(false);

  const {
    engagements,
    nextAfter,
    loadedAt,
    loading,
    loadingMore,
    stale,
    unavailableForRole,
    errorMessage,
    reloadEngagements,
    prependEngagement,
    removeStaleEngagement,
    loadMoreEngagements,
    handleAuthFailure,
  } = useAuditEngagements({ access, verifyingNavigation, onAccessChange });

  useEffect(() => {
    setCreating(false);
    focusedInitialDetail.current = false;
  }, [access.memberId, access.role, access.workspaceId]);

  useEffect(() => {
    if (!createRequested) return;
    onCreateRequestHandled?.();
    if (access.role === "operator") setCreating(true);
  }, [access.role, createRequested, onCreateRequestHandled]);

  useEffect(() => {
    if (
      !verifyingNavigation
      && requestedEngagementId
      && !focusedInitialDetail.current
      && !loading
    ) {
      focusedInitialDetail.current = true;
      setFocusDetailOnLoad(true);
    }
  }, [loading, requestedEngagementId, verifyingNavigation]);

  const handleHeadingFocused = useCallback(() => setFocusDetailOnLoad(false), []);
  const focusSelectedEvidence = useCallback((heading: HTMLHeadingElement | null) => {
    if (heading && sampleFocusSearch === search) {
      heading.focus();
      setSampleFocusSearch(undefined);
    }
  }, [sampleFocusSearch, search]);
  const activeEngagementId = requestedEngagementId ?? engagements[0]?.id;

  function selectItem(selection?: AuditSelection, focusEvidence = false) {
    const target = buildEngagementsSearch({ engagementId: activeEngagementId, item: selection, followUpId: requestedFollowUpId });
    setSampleFocusSearch(focusEvidence ? target : undefined);
    onNavigateSearch(target, { replace: true });
  }

  if (verifyingNavigation) {
    return <EngagementsSkeleton label="Verifying workspace access" />;
  }

  if (unavailableForRole) {
    return (
      <EmptyState
        title="Audit engagements unavailable"
        description="Audit engagements are not available for your current workspace role."
        headingLevel={2}
      />
    );
  }

  if (loading && engagements.length === 0) {
    return <EngagementsSkeleton />;
  }

  if (errorMessage && engagements.length === 0) {
    return (
      <Banner
        status="error"
        role="alert"
        title={errorMessage}
        endContent={<Button label="Retry" onClick={reloadEngagements} />}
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

  // A reviewer with several engagements starts on the list of them; one engagement opens directly.
  if (access.role === "reviewer" && !requestedEngagementId && engagements.length > 1) {
    return (
      <VStack gap={4} className="engagements-workspace">
        {stale && loadedAt && (
          <Banner
            status="warning"
            role="status"
            title="Engagements list could not be refreshed"
            description={<>Showing results loaded at <CheckTimestamp value={loadedAt} />.</>}
            endContent={<Button label="Retry" onClick={reloadEngagements} />}
          />
        )}
        <ReviewerStartList
          engagements={engagements}
          nextAfter={nextAfter}
          loadingMore={loadingMore}
          onOpen={(engagement) => {
            setFocusDetailOnLoad(true);
            onNavigateSearch(buildEngagementsSearch({ engagementId: engagement.id }));
          }}
          onLoadMore={() => void loadMoreEngagements()}
        />
      </VStack>
    );
  }

  let detailPane: ReactNode;
  if (activeEngagementId) {
    detailPane = (
      <EngagementDetailSheet
        key={`${access.workspaceId}:${access.memberId}:${access.role}:${activeEngagementId}`}
        access={access}
        engagementId={activeEngagementId}
        requestedItem={requestedItem}
        requestedFollowUpId={requestedFollowUpId}
        detailRefreshNonce={detailRefreshNonce}
        focusHeadingOnLoad={focusDetailOnLoad}
        onHeadingFocused={handleHeadingFocused}
        headingRef={detailHeadingRef}
        onSelectItem={selectItem}
        onSelectSample={(selection) => selectItem(selection, true)}
        selectedEvidenceHeadingRef={focusSelectedEvidence}
        onOpenFollowUp={(followUpId) => {
          onNavigateSearch(
            buildEngagementsSearch({
              engagementId: activeEngagementId,
              item: requestedItem === "invalid" ? undefined : requestedItem,
              followUpId,
            }),
          );
        }}
        onCloseFollowUp={() => {
          onNavigateSearch(
            buildEngagementsSearch({
              engagementId: activeEngagementId,
              item: requestedItem === "invalid" ? undefined : requestedItem,
            }),
            { replace: true },
          );
        }}
        onRevoked={reloadEngagements}
        onBackToList={() => {
          if (selectedRowButtonRef.current) {
            selectedRowButtonRef.current.focus();
          } else {
            onNavigateSearch(buildEngagementsSearch({}), { replace: true });
          }
        }}
        onEngagementMissing={() => removeStaleEngagement(activeEngagementId)}
        onAuthFailure={handleAuthFailure}
      />
    );
  } else {
    detailPane = (
      <VStack gap={4} className="engagements-detail-sheet">
        {emptyState}
      </VStack>
    );
  }

  // A reviewer with nothing assigned has no list to show: one empty state says what happens next.
  const onlyEmptyState = !activeEngagementId;

  return (
    <VStack gap={4} className="engagements-workspace">
      {stale && loadedAt && (
        <Banner
          status="warning"
          role="status"
          title="Engagements list could not be refreshed"
          description={<>Showing results loaded at <CheckTimestamp value={loadedAt} />.</>}
          endContent={<Button label="Retry" onClick={reloadEngagements} />}
        />
      )}

      {errorMessage && engagements.length > 0 && (
        <Banner
          status="error"
          role="alert"
          title={errorMessage}
          endContent={<Button label="Retry" onClick={reloadEngagements} />}
        />
      )}

      {onlyEmptyState ? emptyState : (
        <div className="evidence-layout">
          <EngagementList
            access={access}
            engagements={engagements}
            activeEngagementId={activeEngagementId}
            creating={false}
            nextAfter={nextAfter}
            loadingMore={loadingMore}
            selectedRowButtonRef={selectedRowButtonRef}
            onSelectEngagement={(engagement) => {
              setFocusDetailOnLoad(true);
              onNavigateSearch(buildEngagementsSearch({ engagementId: engagement.id }), {
                replace: true,
              });
            }}
            onLoadMore={() => void loadMoreEngagements()}
          />

          {detailPane}
        </div>
      )}
      {createDrawer}
    </VStack>
  );
}
