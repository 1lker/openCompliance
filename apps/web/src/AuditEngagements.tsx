import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { CheckTimestamp } from "./WorkspaceOverview";
import { CreateEngagementForm } from "./audit-engagements/CreateEngagementForm";
import { EngagementsSkeleton } from "./audit-engagements/EngagementsSkeleton";
import { EngagementDetailSheet } from "./audit-engagements/EngagementDetailSheet";
import { EngagementList } from "./audit-engagements/EngagementList";
import { buildEngagementsSearch, parseEngagementParams } from "./audit-engagements/helpers";
import type { AuditEngagementsProps, AuditSelection } from "./audit-engagements/types";
import { useAuditEngagements } from "./audit-engagements/useAuditEngagements";
import "./audit-engagements/audit-engagements.css";

export type { AuditEngagementsProps };

export default function AuditEngagements({
  access,
  search,
  verifyingNavigation = false,
  onNavigateSearch,
  onAccessChange,
}: AuditEngagementsProps) {
  const { engagementId: requestedEngagementId, item: requestedItem, followUpId: requestedFollowUpId } = useMemo(
    () => parseEngagementParams(search),
    [search],
  );

  const [creating, setCreating] = useState(false);
  const [detailRefreshNonce, setDetailRefreshNonce] = useState(0);
  const [focusDetailOnLoad, setFocusDetailOnLoad] = useState(false);
  const [sampleFocusSearch, setSampleFocusSearch] = useState<string>();

  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const createHeadingRef = useRef<HTMLHeadingElement>(null);
  const newButtonRef = useRef<HTMLButtonElement>(null);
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
    if (
      !verifyingNavigation
      && requestedEngagementId
      && !focusedInitialDetail.current
      && !loading
      && !creating
    ) {
      focusedInitialDetail.current = true;
      setFocusDetailOnLoad(true);
    }
  }, [creating, loading, requestedEngagementId, verifyingNavigation]);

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
      title={access.role === "operator" ? "No audit engagements yet" : "No audit engagements assigned"}
      description={
        access.role === "operator"
          ? "Create a scoped engagement to share selected records with a reviewer."
          : "An operator in this workspace shares an audit engagement with you. It appears here with its audit period and the records it covers."
      }
      headingLevel={2}
      actions={
        access.role === "operator" ? (
          <Button label="Create engagement" variant="primary" onClick={() => setCreating(true)} />
        ) : undefined
      }
    />
  );

  let detailPane: ReactNode;
  if (creating && access.role === "operator") {
    detailPane = (
      <CreateEngagementForm
        access={access}
        headingRef={createHeadingRef}
        onCreated={(created) => {
          setCreating(false);
          prependEngagement(created);
          onNavigateSearch(buildEngagementsSearch({ engagementId: created.id }));
          reloadEngagements();
          setDetailRefreshNonce((value) => value + 1);
        }}
        onCancel={() => {
          setCreating(false);
          window.requestAnimationFrame(() => newButtonRef.current?.focus());
        }}
        onAuthFailure={handleAuthFailure}
      />
    );
  } else if (activeEngagementId) {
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
  const onlyEmptyState = !creating && !activeEngagementId && access.role !== "operator";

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
            creating={creating}
            nextAfter={nextAfter}
            loadingMore={loadingMore}
            newButtonRef={newButtonRef}
            selectedRowButtonRef={selectedRowButtonRef}
            onStartCreate={() => setCreating(true)}
            onSelectEngagement={(engagement) => {
              setCreating(false);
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
    </VStack>
  );
}
