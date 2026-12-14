import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useOwnPageHeader } from "./routes/workspaceRouteContext";
import { SEARCH_DEBOUNCE_MS } from "./shared/limits";
import { useActionToast } from "./ui/feedback";
import { ContentStack, FilterBar, FilterSelector, Page, PageFailure } from "./ui/layout";
import { PageHostProvider } from "./ui/layout/PageHostContext";
import { OverlayPresence } from "./ui/overlay/OverlayPresence";
import { auditsListTabs } from "./audits/AuditsShell";
import { CreateEngagementDrawer } from "./audit-engagements/CreateEngagementForm";
import { EngagementDetailSheet } from "./audit-engagements/EngagementDetailSheet";
import { EngagementList } from "./audit-engagements/EngagementList";
import { EngagementPeek } from "./audit-engagements/EngagementPeek";
import { EngagementRecordPending, EngagementsSkeleton } from "./audit-engagements/EngagementsSkeleton";
import { ReviewerStartList } from "./audit-engagements/ReviewerStartList";
import { buildEngagementsSearch, parseEngagementParams, selectionKey } from "./audit-engagements/helpers";
import type {
  AuditEngagement,
  AuditEngagementsProps,
  AuditSelection,
  EngagementState,
} from "./audit-engagements/types";
import { useAuditEngagements } from "./audit-engagements/useAuditEngagements";

const ALL_STATES_VALUE = "all";
const STATE_FILTER_OPTIONS: { value: string; label: string }[] = [
  { value: ALL_STATES_VALUE, label: "All statuses" },
  { value: "draft", label: "Draft" },
  { value: "released", label: "Released" },
  { value: "access_scheduled", label: "Access scheduled" },
  { value: "in_review", label: "In review" },
  { value: "reviewer_removed", label: "Reviewer removed" },
  { value: "completed", label: "Completed" },
  { value: "access_ended", label: "Access ended" },
];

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
  const {
    engagementId: requestedEngagementId,
    peekId: requestedPeekId,
    after: requestedAfter,
    item: requestedItem,
    followUpId: requestedFollowUpId,
  } = useMemo(() => parseEngagementParams(search), [search]);

  const toast = useActionToast();
  const [creating, setCreating] = useState(false);
  const [searchInput, setSearchInput] = useState("");
  const [committedQuery, setCommittedQuery] = useState("");
  const [stateFilter, setStateFilter] = useState<EngagementState | "">("");
  const [hasSeenEngagements, setHasSeenEngagements] = useState(false);
  const [detailRefreshNonce, setDetailRefreshNonce] = useState(0);
  const [focusDetailOnLoad, setFocusDetailOnLoad] = useState(false);
  const [sampleFocusTarget, setSampleFocusTarget] = useState<{ engagementId: string; itemKey: string }>();

  useEffect(() => {
    const trimmed = searchInput.trim();
    if (trimmed === committedQuery) return undefined;
    const timer = window.setTimeout(() => setCommittedQuery(trimmed), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [committedQuery, searchInput]);

  const listFilters = useMemo(
    () => (committedQuery || stateFilter
      ? {
        ...(committedQuery ? { q: committedQuery } : {}),
        ...(stateFilter ? { state: stateFilter } : {}),
      }
      : undefined),
    [committedQuery, stateFilter],
  );
  const searchPending = searchInput.trim() !== committedQuery;
  const hasActiveFilters = Boolean(committedQuery || searchInput.trim() || stateFilter);

  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const focusedRecordIdRef = useRef<string | undefined>(undefined);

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
    filtersPending,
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
    filters: access.role === "operator" ? listFilters : undefined,
    onAfterChange: handleAfterChange,
    onAccessChange,
  });

  useEffect(() => {
    if (engagements.length > 0) setHasSeenEngagements(true);
  }, [engagements.length]);

  useEffect(() => {
    setCreating(false);
    setSearchInput("");
    setCommittedQuery("");
    setStateFilter("");
    setHasSeenEngagements(false);
    setSampleFocusTarget(undefined);
    focusedRecordIdRef.current = undefined;
  }, [access.memberId, access.role, access.workspaceId]);

  useEffect(() => {
    if (!createRequested) return;
    onCreateRequestHandled?.();
    if (access.role === "operator") setCreating(true);
  }, [access.role, createRequested, onCreateRequestHandled]);

  const recordEngagementId = requestedEngagementId;

  useOwnPageHeader(Boolean(recordEngagementId) && !unavailableForRole && access.role !== "tester");

  useEffect(() => {
    if (
      !verifyingNavigation
      && recordEngagementId
      && focusedRecordIdRef.current !== recordEngagementId
    ) {
      focusedRecordIdRef.current = recordEngagementId;
      setFocusDetailOnLoad(true);
      setSampleFocusTarget(undefined);
    } else if (!recordEngagementId) {
      focusedRecordIdRef.current = undefined;
      setSampleFocusTarget(undefined);
    }
  }, [recordEngagementId, verifyingNavigation]);

  const handleHeadingFocused = useCallback(() => setFocusDetailOnLoad(false), []);
  const handleSelectedEvidenceFocused = useCallback(() => setSampleFocusTarget(undefined), []);

  function selectItem(selection?: AuditSelection, focusEvidence = false) {
    setSampleFocusTarget(
      focusEvidence && recordEngagementId && selection
        ? { engagementId: recordEngagementId, itemKey: selectionKey(selection) }
        : undefined,
    );
    onNavigateSearch(
      buildEngagementsSearch({
        engagementId: recordEngagementId,
        section: "evidence",
        item: selection,
      }),
      { settled: true },
    );
  }

  if (verifyingNavigation) {
    if (requestedEngagementId && !unavailableForRole && access.role !== "tester") {
      return (
        <Page type="record" hideHeader>
          <EngagementRecordPending label="Verifying engagement access" />
        </Page>
      );
    }
    return (
      <Page type="register">
        <EngagementsSkeleton label="Verifying workspace access" />
      </Page>
    );
  }

  if (access.role === "tester" || unavailableForRole) {
    return (
      <Page type="register" actions={null}>
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Audit engagements unavailable"
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (recordEngagementId) {
    return (
      <EngagementDetailSheet
        key={`${access.workspaceId}:${access.memberId}:${access.role}:${recordEngagementId}`}
        access={access}
        engagementId={recordEngagementId}
        requestedItem={requestedItem}
        requestedFollowUpId={requestedFollowUpId}
        detailRefreshNonce={detailRefreshNonce}
        focusHeadingOnLoad={focusDetailOnLoad}
        onHeadingFocused={handleHeadingFocused}
        focusSelectedEvidence={Boolean(
          sampleFocusTarget
          && sampleFocusTarget.engagementId === recordEngagementId
          && requestedItem
          && requestedItem !== "invalid"
          && selectionKey(requestedItem) === sampleFocusTarget.itemKey,
        )}
        onSelectedEvidenceFocused={handleSelectedEvidenceFocused}
        onSelectItem={selectItem}
        onSelectSample={(selection) => selectItem(selection, true)}
        onOpenFollowUp={(followUpId) => {
          onNavigateSearch(
            buildEngagementsSearch({
              engagementId: recordEngagementId,
              section: "feedback",
              followUpId,
            }),
            { settled: true },
          );
        }}
        onCloseFollowUp={() => {
          onNavigateSearch(
            buildEngagementsSearch({
              engagementId: recordEngagementId,
              section: "feedback",
            }),
            { replace: true, settled: true },
          );
        }}
        onRevoked={reloadEngagements}
        onEngagementMissing={() => removeStaleEngagement(recordEngagementId)}
        onAuthFailure={handleAuthFailure}
        headingRef={detailHeadingRef}
      />
    );
  }

  if (loading && engagements.length === 0) {
    return (
      <Page type="register">
        <EngagementsSkeleton />
      </Page>
    );
  }

  if (errorMessage && engagements.length === 0 && !loadedAt) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          title={errorMessage}
          onRetry={retryEngagements}
        />
      </Page>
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

  const notices = (stale && loadedAt) || errorMessage ? (
    <ContentStack>
      {stale && loadedAt && (
        <PageFailure
          kind="refresh"
          title="Engagements list could not be refreshed"
          loadedAt={loadedAt}
          onRetry={retryEngagements}
        />
      )}
      {errorMessage && (
        <PageFailure
          kind="refresh"
          title={errorMessage}
          loadedAt={loadedAt}
          isRetrying={loadingPage}
          onRetry={retryEngagements}
        />
      )}
    </ContentStack>
  ) : undefined;

  if (access.role === "reviewer" && (engagements.length > 0 || page > 1 || hasMore)) {
    return (
      <Page type="register" notice={notices}>
        <ReviewerStartList
          engagements={engagements}
          page={page}
          hasMore={hasMore}
          loadingPage={loadingPage}
          onPageChange={goToPage}
        />
      </Page>
    );
  }

  const peekIndex = requestedPeekId
    ? engagements.findIndex((candidate) => candidate.id === requestedPeekId)
    : -1;
  const peekSummary = peekIndex >= 0 ? engagements[peekIndex] : undefined;
  const previousEngagement = peekIndex > 0 ? engagements[peekIndex - 1] : undefined;
  const nextEngagement = peekIndex >= 0 && peekIndex < engagements.length - 1
    ? engagements[peekIndex + 1]
    : undefined;

  function openPeek(engagement: AuditEngagement) {
    onNavigateSearch(
      buildEngagementsSearch({ after: requestedAfter, peekId: engagement.id }),
      { replace: Boolean(requestedPeekId), settled: true },
    );
  }

  function stepPeek(engagement: AuditEngagement) {
    onNavigateSearch(
      buildEngagementsSearch({ after: requestedAfter, peekId: engagement.id }),
      { replace: true, settled: true },
    );
  }

  function closePeek() {
    if (!requestedPeekId) return;
    onNavigateSearch(
      buildEngagementsSearch({ after: requestedAfter }),
      { unwindPeek: true, settled: true },
    );
  }

  const overlays = (
    <>
      <OverlayPresence value={!creating ? requestedPeekId : null}>
        {(peekId) => (
          <EngagementPeek
            access={access}
            peekId={peekId}
            summary={peekSummary}
            onClose={closePeek}
            onPrevious={previousEngagement ? () => stepPeek(previousEngagement) : undefined}
            onNext={nextEngagement ? () => stepPeek(nextEngagement) : undefined}
            hasNavigation={peekIndex >= 0 && engagements.length > 1}
            onOpenFullRecord={(section) => onNavigateSearch(buildEngagementsSearch({ engagementId: peekId, section }))}
            onMissing={removeStaleEngagement}
            onAuthFailure={handleAuthFailure}
          />
        )}
      </OverlayPresence>
      {createDrawer}
    </>
  );

  const showFilterBar = access.role === "operator" && (hasSeenEngagements || hasActiveFilters || engagements.length > 0);
  const filterCount = loading && engagements.length === 0
    ? undefined
    : engagements.length === 1
      ? (hasMore ? "Showing 1+ engagement" : "1 engagement")
      : `${engagements.length}${hasMore ? "+" : ""} engagements`;

  function clearFilters() {
    setSearchInput("");
    setCommittedQuery("");
    setStateFilter("");
  }

  const filterBar = showFilterBar ? (
    <FilterBar
      label="Filter audit engagements"
      count={filterCount}
      endContent={hasActiveFilters ? (
        <Button label="Clear filters" variant="ghost" onClick={clearFilters} />
      ) : undefined}
    >
      <TextInput
        label="Search engagements"
        isLabelHidden
        placeholder="Search engagements"
        type="search"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchInput}
        onChange={setSearchInput}
      />
      <FilterSelector
        label="Status"
        isLabelHidden
        value={stateFilter || ALL_STATES_VALUE}
        defaultValue={ALL_STATES_VALUE}
        onChange={(next) => setStateFilter(!next || next === ALL_STATES_VALUE ? "" : (next as EngagementState))}
        options={STATE_FILTER_OPTIONS}
      />
    </FilterBar>
  ) : undefined;

  const filteredEmptyState = (
    <EmptyState
      isCompact
      headingLevel={2}
      title="No matching engagements"
      description="No audit engagements match your current search or status filter."
      actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
    />
  );

  return (
    <PageHostProvider areaTabs={auditsListTabs(access, "engagements", filterBar)}>
      <Page
        type="register"
        notice={notices}
        overlays={overlays}
      >
        {engagements.length === 0 && page === 1 && !hasMore ? (
          !hasActiveFilters && (loadingPage || filtersPending || searchPending) ? (
            <EngagementsSkeleton />
          ) : hasActiveFilters ? (
            filteredEmptyState
          ) : (
            emptyState
          )
        ) : (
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
      </Page>
    </PageHostProvider>
  );
}
