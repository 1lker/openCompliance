import { evidenceText, evidenceCount } from "./messages";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { isCheckStatus, type ApiError, type CheckStatus, type WorkspaceAccess } from "../api";
import { isReviewerInspectableSelection, pinnedSelectionLabel } from "../audit-engagements/helpers";
import { ReviewerFeedbackDrawers, type FeedbackDrawerKind } from "../audit-engagements/ReviewerFeedbackForms";
import { readAuditCheckRevision } from "../audit-engagements/transport";
import type { AuditCheckEvidence, AuditEngagement } from "../audit-engagements/types";
import { ControlScopeError } from "../controls/transport";
import { testTitle } from "../i18n/testTitles";
import { myWorkKeys } from "../my-work/queries";
import { hrefForViewSearch } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError, isRecordLevelForbiddenError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useRecordTitle } from "../ui/documentTitle";
import { EmptyState, FilterBar, InlineFacts, ListRow, Page, PageFailure, RowGroup, RowGroups, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DISPOSITION_FORMS, DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { formOf } from "../ui/status/StatusMark";
import { views } from "../workspace-nav";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { checkCrumbs } from "./CheckDetail";
import { clearReturnFocus, pendingReturnFocus, rememberReturnFocus } from "./returnFocus";
import { evidencePageSearch, openCheckSearch, SHARED_CHECK_DIGEST_PARAM, SHARED_CHECK_ENGAGEMENT_PARAM } from "./route";
import { RESULT_OPTIONS } from "./resultOptions";
import { SharedCheckRecord } from "./SharedCheckRecord";
import { type PinnedCheckSelection, type SharedCheckFollowUp, type SharedCheckItem } from "./sharedChecks";
import { useSharedChecks } from "./useSharedChecks";

function checkSelectionStatus(selection: PinnedCheckSelection) {
  if (selection.withdrawnAt) return <LifecycleText kind="retention" state="withdrawn" />;
  if (selection.redactionMissing) return <LifecycleText kind="retention" state="restricted_export" />;
  if (selection.tombstonedAt && !selection.redacted) return <LifecycleText kind="retention" state="tombstoned" />;
  if (selection.status) return <CheckResultBadge result={selection.status} />;
  return null;
}

/**
 * The row's one follow-up fact: the answered follow-ups the reviewer has to read first, else those awaiting the
 * operator. The check's detail lists every open follow-up with its turn.
 */
function rowFollowUpFact(followUps: readonly SharedCheckFollowUp[]): string | null {
  const open = followUps.filter((fu) => fu.turnState !== "resolved");
  const answered = open.filter((fu) => fu.turnState === "waiting_on_reviewer").length;
  const waitingOp = open.length - answered;
  if (answered > 0) return evidenceCount("answered", answered);
  if (waitingOp === 0) return null;
  return evidenceCount("waiting", waitingOp);
}

/** The Evidence URL of one shared check, at its revision in its engagement. */
function sharedCheckSearch({ engagement, selection }: SharedCheckItem): string {
  const params = new URLSearchParams(openCheckSearch(evidencePageSearch(null), { id: selection.checkId }));
  params.set(SHARED_CHECK_ENGAGEMENT_PARAM, engagement.id);
  params.set(SHARED_CHECK_DIGEST_PARAM, selection.evidenceRevisionDigest);
  return `?${params}`;
}

type EngagementChecks = { engagement: AuditEngagement; items: SharedCheckItem[] };

/** The shared checks of each engagement, in the order the engagements were read. */
function groupByEngagement(items: readonly SharedCheckItem[]): EngagementChecks[] {
  const groups: EngagementChecks[] = [];
  for (const item of items) {
    const group = groups.find((candidate) => candidate.engagement.id === item.engagement.id);
    if (group) group.items.push(item);
    else groups.push({ engagement: item.engagement, items: [item] });
  }
  return groups;
}

function checkLoadErrorText(error: unknown): string {
  if (isRecordLevelForbiddenError(error)) {
    return error.code === "audit_record_withdrawn"
      ? evidenceText("evidence.accessToThisRecordHasBeenWithdrawn")
      : evidenceText("evidence.thisEngagementRestrictsConnectorCheckReceiptsTo");
  }
  return evidenceText("evidence.couldNotLoadThisSharedCheckRevision");
}

/**
 * Reviewer `/evidence` workspace: lists checks pinned to the reviewer's open audit engagements. A check named in the
 * URL (`?check=`) is a page of its own, at its pinned revision and inside the engagement's redaction boundaries.
 */
export default function ReviewerSharedEvidence({
  access,
  requestedCheckId,
  requestedEngagementId,
  requestedDigest,
  requestedResult = null,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  requestedCheckId?: string;
  /** The engagement whose copy of the check is meant; a link without it opens the first one. */
  requestedEngagementId?: string;
  /** The revision that engagement holds; without it, or once it is replaced, the engagement's first copy opens. */
  requestedDigest?: string;
  /** The result a link asks for; the list shows only those checks, and says so. */
  requestedResult?: CheckStatus | null;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const [feedbackDrawer, setFeedbackDrawer] = useState<FeedbackDrawerKind>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  const { queryKey, query: sharedQuery } = useSharedChecks(access);

  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  useEffect(() => {
    const error = sharedQuery.error;
    if (!error) return;
    if (error instanceof ControlScopeError) onAccessChangeRef.current();
    else if (isAuthError(error) && !isRecordLevelForbiddenError(error)) onAccessChangeRef.current(error);
  }, [sharedQuery.error]);

  const items = useMemo(() => sharedQuery.data?.items ?? [], [sharedQuery.data?.items]);
  const failedCount = sharedQuery.data?.failedCount ?? 0;

  const groups = useMemo(() => groupByEngagement(items), [items]);
  const ordered = useMemo(() => groups.flatMap((group) => group.items), [groups]);

  /** The check the URL names, at the revision and in the engagement it names: a check can be shared more than once. */
  const activeItem = useMemo(() => {
    if (!requestedCheckId) return undefined;
    const matches = ordered.filter((item) => item.selection.checkId === requestedCheckId);
    const inEngagement = matches.filter((item) => item.engagement.id === requestedEngagementId);
    return inEngagement.find((item) => item.selection.evidenceRevisionDigest === requestedDigest) ?? inEngagement[0] ?? matches[0];
  }, [ordered, requestedCheckId, requestedEngagementId, requestedDigest]);

  const missingRequestedCheck = Boolean(requestedCheckId && sharedQuery.isSuccess && !activeItem);
  const canInspectActive = Boolean(activeItem && isReviewerInspectableSelection(activeItem.selection));
  useRecordTitle(missingRequestedCheck ? t("evidence.checkNotFound") : requestedCheckId && activeItem ? testTitle(activeItem.selection.title) : undefined);

  const checkQuery = useQuery<AuditCheckEvidence>({
    queryKey: [
      "audit-engagements",
      ...sessionScopeKey(access),
      "reviewer-shared-check-detail",
      activeItem?.engagement.id ?? "",
      activeItem?.selection.checkId ?? "",
      activeItem?.selection.evidenceRevisionDigest ?? "",
    ] as const,
    enabled: canInspectActive,
    queryFn: async ({ signal }) => {
      if (!activeItem) throw new Error(t("evidence.noSharedCheckSelected"));
      const evidence = await readAuditCheckRevision(
        activeItem.engagement.id,
        activeItem.selection.checkId,
        activeItem.selection.evidenceRevisionDigest,
        withRequestTimeout(signal),
      );
      if (!sameMemberScope(evidence.access, access)) throw new ControlScopeError();
      return evidence;
    },
  });

  useEffect(() => {
    const error = checkQuery.error;
    if (!error) return;
    if (error instanceof ControlScopeError) {
      onAccessChangeRef.current();
    } else if (isRecordLevelForbiddenError(error) || isNotFoundError(error)) {
      void queryClient.invalidateQueries({ queryKey });
    } else if (isAuthError(error)) {
      onAccessChangeRef.current(error);
    }
  }, [checkQuery.error, queryClient, queryKey]);

  // The record replaces the list, so focus moves to its heading once the revision is read.
  const openedKey = activeItem && !(canInspectActive && checkQuery.isPending) ? activeItem.key : undefined;
  useEffect(() => {
    if (openedKey) headingRef.current?.focus();
  }, [openedKey]);

  const handleSelectItem = useCallback(
    (item: SharedCheckItem) => {
      setFeedbackDrawer(null);
      onNavigateSearch(sharedCheckSearch(item), { settled: true });
    },
    [onNavigateSearch],
  );

  const handleRefreshAll = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: ["audit-engagements", ...sessionScopeKey(access)] });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
  }, [access, queryClient]);

  if (sharedQuery.isPending) {
    return requestedCheckId
      ? <PageSkeleton kind="record" hasOutcome label={t("evidence.loadingCheck")}
          breadcrumbs={checkCrumbs(hrefForViewSearch(evidencePageSearch(null)), t("evidence.check"))} />
      : <WorkspacePending view="evidence" />;
  }

  if (sharedQuery.isError) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          title={t("evidence.couldNotLoadSharedChecks")}
          description={t("evidence.sharedAuditEngagementChecksCouldNotBe")}
          onRetry={() => void sharedQuery.refetch()}
        />
      </Page>
    );
  }

  const partialFailureNotice = failedCount > 0 ? (
    <PageFailure
      kind="refresh"
      title={evidenceCount("unloaded", failedCount)}
      onRetry={() => void sharedQuery.refetch()}
    />
  ) : undefined;

  if (items.length === 0) {
    if (requestedCheckId) {
      return (
        <Page type="register" notice={partialFailureNotice}>
          <RecordNotFound title={t("evidence.checkNotFound")} back={{ href: views.evidence.href, label: t("evidence.backToChecks") }} />
        </Page>
      );
    }
    return (
      <Page type="register" notice={partialFailureNotice}>
        <EmptyState
          headingLevel={2}
          variant="first-use"
          hint={t("evidence.checkResultsSelectedForYourAuditEngagements")}
        >
          {t("evidence.noChecksYet")}
        </EmptyState>
      </Page>
    );
  }

  /** The way back from a check gives the keyboard back to its row. */
  const focusReturnRow = (node: HTMLAnchorElement | null) => {
    if (!node || pendingReturnFocus() === undefined) return;
    clearReturnFocus();
    node.focus();
  };

  /** Title, the result at the end of its line, and one muted line: the review's state, a follow-up, the repository. */
  const renderCheckRow = (item: SharedCheckItem) => {
    const reviewState = item.disposition
      ? formOf(DISPOSITION_FORMS, item.disposition.disposition).label
      : isReviewerInspectableSelection(item.selection) ? t("evidence.needsReview") : null;
    const followUp = rowFollowUpFact(item.followUps);
    const hasMeta = Boolean(item.disposition || reviewState || followUp || item.selection.repository);
    return (
      <ListRow
        key={item.key}
        title={pinnedSelectionLabel(item.selection)}
        status={checkSelectionStatus(item.selection)}
        meta={hasMeta ? (
          <InlineFacts
            items={[
              item.disposition ? <DispositionText disposition={item.disposition.disposition} /> : reviewState,
              followUp,
              item.selection.repository,
            ]}
          />
        ) : undefined}
        metaTitle={[reviewState, followUp, item.selection.repository].filter(Boolean).join(", ")}
        href={hrefForViewSearch(sharedCheckSearch(item))}
        onActivate={() => handleSelectItem(item)}
        triggerRef={item.key === pendingReturnFocus() ? focusReturnRow : undefined}
      />
    );
  };

  const overlays = activeItem && canInspectActive ? (
    <ReviewerFeedbackDrawers
      access={access}
      engagementId={activeItem.engagement.id}
      selection={activeItem.selection}
      selectionLabel={pinnedSelectionLabel(activeItem.selection)}
      activeDrawer={feedbackDrawer}
      onClose={() => setFeedbackDrawer(null)}
      onCommitted={() => {
        setFeedbackDrawer(null);
        handleRefreshAll();
      }}
      onEngagementMissing={handleRefreshAll}
      onAuthFailure={onAccessChange}
    />
  ) : undefined;

  const checksHref = hrefForViewSearch(evidencePageSearch(null));

  if (missingRequestedCheck) {
    return (
      <Page type="record" keepsHeaderEmbedded title={t("evidence.check")} breadcrumbs={checkCrumbs(checksHref, t("evidence.check"))}
        notice={partialFailureNotice}>
        <RecordNotFound title={t("evidence.checkNotFound")} back={{ href: checksHref, label: t("evidence.backToChecks") }} />
      </Page>
    );
  }

  if (activeItem) {
    const index = ordered.indexOf(activeItem);
    const previous = ordered[index - 1];
    const next = ordered[index + 1];
    return (
      <SharedCheckRecord
        key={activeItem.key}
        item={activeItem}
        evidence={canInspectActive && !checkQuery.isError ? checkQuery.data : undefined}
        isPending={canInspectActive && checkQuery.isPending}
        loadError={canInspectActive && checkQuery.isError ? checkLoadErrorText(checkQuery.error) : undefined}
        onRetry={() => void checkQuery.refetch()}
        onOpenFeedback={setFeedbackDrawer}
        checksHref={checksHref}
        onLeave={() => rememberReturnFocus(activeItem.key)}
        headingRef={headingRef}
        notice={partialFailureNotice}
        overlays={overlays}
        navigation={ordered.length > 1 ? {
          position: index + 1,
          total: ordered.length,
          onPrevious: previous && (() => handleSelectItem(previous)),
          onNext: next && (() => handleSelectItem(next)),
        } : undefined}
      />
    );
  }

  const shown = requestedResult ? items.filter((item) => item.selection.status === requestedResult) : items;
  const showResult = (result: CheckStatus | null) => onNavigateSearch(evidencePageSearch(null, { result }), { settled: true });

  return (
    <Page type="register" notice={partialFailureNotice}>
      <Region
        title={t("evidence.sharedChecks")}
        headingId="shared-checks-heading"
        meta={(
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {evidenceCount("checks", shown.length)}
          </Text>
        )}
      >
        {requestedResult && (
          <FilterBar label={t("evidence.filterChecksByResultAndConnector")}>
            <Selector
              label={t("evidence.result")}
              isLabelHidden
              placeholder={t("evidence.result")}
              hasClear
              options={RESULT_OPTIONS}
              value={requestedResult}
              onChange={(value) => showResult(isCheckStatus(value) ? value : null)}
            />
          </FilterBar>
        )}
        {shown.length === 0 ? (
          <EmptyState
            variant="no-results"
            action={<Button label={t("evidence.clearFilters")} variant="secondary" onClick={() => showResult(null)} />}
          >
            {t("evidence.noChecksMatch")}
          </EmptyState>
        ) : (
          <RowGroups>
            {groupByEngagement(shown).map((group) => (
              <RowGroup key={group.engagement.id} label={group.engagement.title}>
                <Rows aria-label={group.engagement.title}>{group.items.map(renderCheckRow)}</Rows>
              </RowGroup>
            ))}
          </RowGroups>
        )}
      </Region>
    </Page>
  );
}
