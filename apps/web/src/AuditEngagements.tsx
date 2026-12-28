import { translate, inlineCount } from "./i18n/auditEngagements";
import { translate as filterText } from "./i18n/controlsFrameworks";
import { useTranslation } from "react-i18next";
import { reachesSection } from "./workspace-session/capabilities";
import { AuditProgramme } from "./audit-engagements/AuditProgramme";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "./ui/states/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CREATE_ENGAGEMENT_BUTTON_ID } from "./routes/createButtons";
import { useOwnPageHeader } from "./routes/workspaceRouteContext";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "./shared/formFocus";
import { useIsNarrow } from "./ui/breakpoints";
import { useActionToast } from "./ui/feedback";
import { useDebouncedSearch } from "./ui/forms/useDebouncedSearch";
import { ContentStack, FilterBar, FilterSelector, Page, PageFailure, ViewTabs } from "./ui/layout";
import { PageHostProvider } from "./ui/layout/PageHostContext";
import { OverlayPresence } from "./ui/overlay/OverlayPresence";
import { auditsListTabs } from "./audits/AuditsShell";
import { CreateEngagementDrawer } from "./audit-engagements/CreateEngagementForm";
import { EngagementDetailSheet } from "./audit-engagements/EngagementDetailSheet";
import { EngagementList } from "./audit-engagements/EngagementList";
import { EngagementPeek } from "./audit-engagements/EngagementPeek";
import { EngagementRecordPending, EngagementsSkeleton } from "./audit-engagements/EngagementsSkeleton";
import { ReviewerStartList } from "./audit-engagements/ReviewerStartList";
import {
  buildEngagementsSearch,
  CLOSED_ENGAGEMENT_STATES,
  ENGAGEMENT_SEARCH_MAX,
  engagementHref,
  OPEN_ENGAGEMENT_STATES,
  parseEngagementParams,
  selectionKey,
} from "./audit-engagements/helpers";
import type {
  AuditEngagement,
  AuditEngagementListFilters,
  AuditEngagementsProps,
  AuditSelection,
  EngagementList as EngagementListId,
  EngagementListParams,
  EngagementState,
} from "./audit-engagements/types";
import { useAuditEngagements } from "./audit-engagements/useAuditEngagements";
import { PageUnavailable } from "./routes/ViewUnavailable";

const ALL_STATES_VALUE = "all";
const stateKeys: Record<EngagementState, string> = {
  draft: "draft",
  released: "released",
  access_scheduled: "accessScheduled",
  in_review: "inReview",
  reviewer_removed: "reviewerRemoved",
  completed: "completed",
  access_ended: "accessEnded",
};

function engagementCount(count: number): string {
  return translate("counts.engagement", { count, value: inlineCount(count), suffix: "" });
}

export type { AuditEngagementsProps };

export default function AuditEngagements({
  access,
  search,
  verifyingNavigation = false,
  createRequested = false,
  onCreateRequestHandled,
  onNavigateSearch,
  onAccessChange,
}: AuditEngagementsProps & { createRequested?: boolean; onCreateRequestHandled?: () => void }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const {
    engagementId: requestedEngagementId,
    peekId: requestedPeekId,
    after: requestedAfter,
    item: requestedItem,
    followUpId: requestedFollowUpId,
    list,
    q: committedQuery,
    state: stateFilter,
  } = useMemo(() => parseEngagementParams(search), [search]);
  // The list, search and status live in the URL beside the page and peek, so a reload, Back or a copied link shows the
  // same list (DESIGN.md 1.4).
  const listParams = useMemo<EngagementListParams>(
    () => ({ list, q: committedQuery, ...(stateFilter ? { state: stateFilter } : {}) }),
    [committedQuery, list, stateFilter],
  );

  const register = useMemo(() => ({ ...listParams, after: requestedAfter }), [listParams, requestedAfter]);
  const { t } = useTranslation();
  const canPlan = reachesSection(access, "manageGovernance");
  const programme = canPlan && !requestedEngagementId && new URLSearchParams(search).get("list") === "programme";
  const toast = useActionToast();
  const narrow = useIsNarrow();
  const [creating, setCreating] = useState(false);
  const [startFrom, setStartFrom] = useState<Pick<AuditEngagement, "id" | "title">>();
  const [hasSeenEngagements, setHasSeenEngagements] = useState(false);
  const [detailRefreshNonce, setDetailRefreshNonce] = useState(0);
  const [focusDetailOnLoad, setFocusDetailOnLoad] = useState(false);
  const [sampleFocusTarget, setSampleFocusTarget] = useState<{ engagementId: string; itemKey: string }>();

  // A changed list, search or status starts again on the first page; an open peek stays.
  const navigateList = useCallback((next: Partial<EngagementListParams>, peekId?: string) => {
    onNavigateSearch(
      buildEngagementsSearch({ ...listParams, ...next, peekId }),
      { replace: true, settled: true },
    );
  }, [listParams, onNavigateSearch]);

  const searchBox = useDebouncedSearch(
    committedQuery,
    (committed) => navigateList({ q: committed }, requestedPeekId),
    { maxLength: ENGAGEMENT_SEARCH_MAX },
  );

  const listFilters = useMemo<AuditEngagementListFilters>(
    () => ({ list, ...(committedQuery ? { q: committedQuery } : {}), ...(stateFilter ? { state: stateFilter } : {}) }),
    [committedQuery, list, stateFilter],
  );
  const searchPending = searchBox.draft.trim() !== committedQuery;
  const hasActiveFilters = Boolean(committedQuery || searchBox.draft.trim() || stateFilter);

  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const createTriggerRef = useRef<HTMLElement | null>(null);
  const focusedRecordIdRef = useRef<string | undefined>(undefined);

  const handleAfterChange = useCallback((nextAfter?: string) => {
    onNavigateSearch(
      buildEngagementsSearch({ ...listParams, after: nextAfter, peekId: requestedPeekId }),
      { replace: true, settled: true },
    );
  }, [listParams, onNavigateSearch, requestedPeekId]);

  const {
    engagements,
    counts,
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
    // The program tab reads the list too: the Open and Closed tabs beside it carry the list's counts.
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
    setHasSeenEngagements(false);
    setSampleFocusTarget(undefined);
    focusedRecordIdRef.current = undefined;
  }, [access.memberId, access.role, access.workspaceId]);

  useEffect(() => {
    if (!createRequested) return;
    onCreateRequestHandled?.();
    setStartFrom(undefined);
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
        ...register,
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
          <EngagementRecordPending label={auditT("verifyingEngagementAccess")} />
        </Page>
      );
    }
    return (
      <Page type="register">
        <EngagementsSkeleton label={auditT("verifyingWorkspaceAccess")} />
      </Page>
    );
  }

  if (access.role === "tester" || unavailableForRole) {
    return (
      <Page type="register" actions={null}>
        <PageUnavailable />
      </Page>
    );
  }

  const createDrawer = access.role === "operator" && (
    <CreateEngagementDrawer
      isOpen={creating}
      access={access}
      startFrom={startFrom}
      onCreated={(created) => {
        setCreating(false);
        prependEngagement(created);
        toast.done(auditT("engagementCreated"));
        onNavigateSearch(buildEngagementsSearch({ engagementId: created.id }));
        reloadEngagements();
        setDetailRefreshNonce((value) => value + 1);
      }}
      onCancel={() => {
        setCreating(false);
        const trigger = createTriggerRef.current;
        createTriggerRef.current = null;
        if (trigger) restoreTriggerFocus(trigger);
        else window.requestAnimationFrame(() => document.getElementById(CREATE_ENGAGEMENT_BUTTON_ID)?.focus());
      }}
      onAuthFailure={handleAuthFailure}
    />
  );

  if (recordEngagementId) {
    return (
      <>
        <EngagementDetailSheet
          key={`${access.workspaceId}:${access.memberId}:${access.role}:${recordEngagementId}`}
          access={access}
          register={register}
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
                ...register,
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
                ...register,
                engagementId: recordEngagementId,
                section: "feedback",
              }),
              { replace: true, settled: true },
            );
          }}
          onRevoked={reloadEngagements}
          onStartNext={(engagement) => {
            createTriggerRef.current = captureExpandedMenuTrigger();
            setStartFrom({ id: engagement.id, title: engagement.title });
            setCreating(true);
          }}
          onEngagementMissing={() => removeStaleEngagement(recordEngagementId)}
          onAuthFailure={handleAuthFailure}
          headingRef={detailHeadingRef}
        />
        {createDrawer}
      </>
    );
  }

  if (!programme && loading && engagements.length === 0) {
    return (
      <Page type="register">
        <EngagementsSkeleton />
      </Page>
    );
  }

  if (!programme && errorMessage && engagements.length === 0 && !loadedAt) {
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
      title={access.role === "operator" ? auditT("noAuditEngagementsYet") : auditT("noAuditsYet")}
      description={
        access.role === "operator"
          ? auditT("createAnEngagementWithTheRecordsTheAuditTeam")
          : auditT("anOperatorOfThisWorkspaceInvitesYouToAn")
      }
      headingLevel={2}
    />
  );

  const notices = (stale && loadedAt) || errorMessage ? (
    <ContentStack>
      {stale && loadedAt && (
        <PageFailure
          kind="refresh"
          title={auditT("engagementsListCouldNotBeRefreshed")}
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
      buildEngagementsSearch({ ...listParams, after: requestedAfter, peekId: engagement.id }),
      { replace: Boolean(requestedPeekId), settled: true },
    );
  }

  function stepPeek(engagement: AuditEngagement) {
    onNavigateSearch(
      buildEngagementsSearch({ ...listParams, after: requestedAfter, peekId: engagement.id }),
      { replace: true, settled: true },
    );
  }

  function closePeek() {
    if (!requestedPeekId) return;
    onNavigateSearch(
      buildEngagementsSearch({ ...listParams, after: requestedAfter }),
      { unwindPeek: true, settled: true },
    );
  }

  const overlays = (
    <>
      <OverlayPresence value={!creating ? requestedPeekId : null}>
        {(peekId) => (
          <EngagementPeek
            access={access}
            register={register}
            peekId={peekId}
            summary={peekSummary}
            onClose={closePeek}
            onPrevious={previousEngagement ? () => stepPeek(previousEngagement) : undefined}
            onNext={nextEngagement ? () => stepPeek(nextEngagement) : undefined}
            hasNavigation={peekIndex >= 0 && engagements.length > 1}
            onOpenFullRecord={(section) => onNavigateSearch(buildEngagementsSearch({ ...register, engagementId: peekId, section }))}
            onMissing={removeStaleEngagement}
            onAuthFailure={handleAuthFailure}
          />
        )}
      </OverlayPresence>
      {createDrawer}
    </>
  );

  const showFilterBar = access.role === "operator" && (hasSeenEngagements || hasActiveFilters || engagements.length > 0);
  // The tabs carry each list's count, so the row's own count is for screen readers; an older server sends no counts.
  const filterCount = loading && engagements.length === 0
    ? undefined
    : counts
      ? <VisuallyHidden role="status">{engagementCount(counts[list])}</VisuallyHidden>
      : translate("counts.engagement", { count: engagements.length, value: inlineCount(engagements.length), suffix: hasMore ? "+" : "" });

  function clearFilters() {
    searchBox.reset("");
    navigateList({ q: "", state: undefined }, requestedPeekId);
  }

  function selectList(next: EngagementListId) {
    if (next === list) return;
    // A status belongs to one list, so switching lists drops it; the search stays.
    navigateList({ list: next, q: searchBox.takeCommittedDraft(), state: undefined });
  }

  const filterBar = showFilterBar ? (
    <FilterBar
      label={auditT("filterAuditEngagements")}
      count={filterCount}
      endContent={hasActiveFilters ? (
        <Button label={auditT("clearFilters")} variant="ghost" icon={<Icon icon="close" />} onClick={clearFilters} />
      ) : undefined}
    >
      <TextInput
        label={auditT("searchEngagements")}
        isLabelHidden
        placeholder={narrow ? filterText("filterSearch") : auditT("searchPlaceholder")}
        type="search"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      <FilterSelector
        label={auditT("status")}
        isLabelHidden
        value={stateFilter ?? ALL_STATES_VALUE}
        defaultValue={ALL_STATES_VALUE}
        onChange={(next) => navigateList(
          { q: searchBox.takeCommittedDraft(), state: !next || next === ALL_STATES_VALUE ? undefined : (next as EngagementState) },
          requestedPeekId,
        )}
        options={[
          { value: ALL_STATES_VALUE, label: auditT("allStatuses") },
          ...(list === "open" ? OPEN_ENGAGEMENT_STATES : CLOSED_ENGAGEMENT_STATES)
            .map((value) => ({ value, label: auditT(stateKeys[value]) })),
        ]}
      />
    </FilterBar>
  ) : undefined;

  const programmeHref = engagementHref() + "?list=programme";
  // Open and Closed are the list's tabs row, under the Audits sections, with its search, status and count at the right
  // end (tabs.md, toolbar.md), as on Access reviews. Each tab carries its list's count under the search.
  const tabCount = (id: EngagementListId) => (counts
    ? <Text type="supporting" color="secondary" hasTabularNumbers>{counts[id]}</Text>
    : undefined);
  const listTabs = (showFilterBar || canPlan) ? (
    <ViewTabs
      label={auditT("engagementLists")}
      level="secondary"
      tabs={[
        { id: "open", label: auditT("open"), href: engagementHref({ list: "open", q: committedQuery }), endContent: tabCount("open") },
        { id: "closed", label: auditT("closed"), href: engagementHref({ list: "closed", q: committedQuery }), endContent: tabCount("closed") },
        ...(canPlan ? [{ id: "programme", label: t("programme.tab"), href: programmeHref }] : []),
      ]}
      currentId={programme ? "programme" : list}
      onSelect={(id) => {
        if (id === "programme") onNavigateSearch("?view=engagements&list=programme");
        else if (programme) onNavigateSearch(buildEngagementsSearch({ list: id === "closed" ? "closed" : "open" }));
        else selectList(id === "closed" ? "closed" : "open");
      }}
      end={programme ? undefined : filterBar}
    />
  ) : undefined;

  if (programme) {
    return (
      <PageHostProvider areaTabs={auditsListTabs(access, "engagements", undefined)}>
        <AuditProgramme access={access} toolbar={listTabs} />
      </PageHostProvider>
    );
  }

  const filteredEmptyState = (
    <OcEmptyState variant="no-results"
      headingLevel={2}
      hint={auditT("noAuditEngagementsMatchYourCurrentSearchOrStatus")}
      action={<Button label={auditT("clearFilters")} variant="secondary" onClick={clearFilters} />}>
      {auditT("noMatchingEngagements")}
    </OcEmptyState>
  );

  const closedEmptyState = (
    <EmptyState
      isCompact
      headingLevel={2}
      title={auditT("noClosedEngagements")}
      description={auditT("anEngagementMovesHereOnceItIsCompletedOr")}
    />
  );

  return (
    <PageHostProvider areaTabs={auditsListTabs(access, "engagements", undefined)}>
      <Page
        type="register"
        toolbar={listTabs}
        notice={notices}
        overlays={overlays}
      >
        {engagements.length === 0 && page === 1 && !hasMore ? (
          !hasActiveFilters && (loadingPage || filtersPending || searchPending) ? (
            <EngagementsSkeleton />
          ) : hasActiveFilters ? (
            filteredEmptyState
          ) : list === "closed" ? (
            closedEmptyState
          ) : counts?.closed ? (
            <EmptyState isCompact headingLevel={2} title={auditT("noOpenEngagements")} />
          ) : (
            emptyState
          )
        ) : (
          <EngagementList
            access={access}
            engagements={engagements}
            activePeekId={requestedPeekId}
            after={requestedAfter}
            listParams={listParams}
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
