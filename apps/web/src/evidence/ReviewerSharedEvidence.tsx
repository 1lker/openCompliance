import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { FollowUpTurnStateText } from "../audit-engagements/FollowUpThreadPanel";
import {
  engagementHref,
  feedbackSelectionKey,
  followUpsForTarget,
  isReviewerInspectableSelection,
  latestDispositionsByTarget,
  pinnedSelectionLabel,
  type TargetDispositionSummary,
  type TargetFollowUpSummary,
} from "../audit-engagements/helpers";
import { PinnedEvidencePanel } from "../audit-engagements/PinnedEvidencePanel";
import {
  ReviewerFeedbackDrawers,
  ReviewerFeedbackForms,
  type FeedbackDrawerKind,
} from "../audit-engagements/ReviewerFeedbackForms";
import { pinnedCheckEngagementHref } from "../audit-engagements/reviewerRunLinks";
import {
  getAuditEngagement,
  listAuditEngagementFeedback,
  listAuditEngagements,
  readAuditCheckRevision,
} from "../audit-engagements/transport";
import type {
  AuditCheckEvidence,
  AuditEngagement,
  AuditFeedbackEvent,
  FollowUpTurnState,
  PinnedSelection,
} from "../audit-engagements/types";
import { ControlScopeError } from "../controls/transport";
import { myWorkKeys } from "../my-work/queries";
import { hrefForViewSearch } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError, isRecordLevelForbiddenError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useRecordTitle } from "../ui/documentTitle";
import {
  ContentStack,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  RegisterTable,
  Rows,
  SplitView,
  TightStack,
} from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Region } from "../ui/Region";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { views } from "../workspace-nav";
import { CheckDetailPending, WorkspacePending } from "../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { evidencePageSearch, openCheckSearch } from "./route";

type PinnedCheckSelection = Extract<PinnedSelection, { kind: "check" }>;

type SharedCheckFollowUp = TargetFollowUpSummary & {
  turnState: FollowUpTurnState;
};

type SharedCheckItem = {
  key: string;
  engagement: AuditEngagement;
  selection: PinnedCheckSelection;
  disposition?: TargetDispositionSummary;
  followUps: SharedCheckFollowUp[];
};

type LoadedSharedChecks = {
  items: SharedCheckItem[];
  failedCount: number;
};

function isOpenForReviewer(engagement: AuditEngagement): boolean {
  return !engagement.revokedAt && (engagement.state === "released" || engagement.state === "in_review");
}

async function listAllOpenReviewerEngagements(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<AuditEngagement[]> {
  const engagements: AuditEngagement[] = [];
  const seenIds = new Set<string>();
  const seenCursors = new Set<string>();
  let after: string | undefined;

  while (true) {
    const page = await listAuditEngagements(after, withRequestTimeout(signal));
    if (!sameMemberScope(page.access, access)) throw new ControlScopeError();
    for (const engagement of page.engagements) {
      if (seenIds.has(engagement.id)) continue;
      seenIds.add(engagement.id);
      if (isOpenForReviewer(engagement)) engagements.push(engagement);
    }
    const next = page.nextAfter ?? undefined;
    if (!next || seenCursors.has(next)) break;
    seenCursors.add(next);
    after = next;
  }

  return engagements;
}

async function listAllEngagementFeedback(
  engagementId: string,
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<{ entries: AuditFeedbackEvent[]; followUpStates: Record<string, FollowUpTurnState> }> {
  const entries: AuditFeedbackEvent[] = [];
  const followUpStates: Record<string, FollowUpTurnState> = {};
  const seenIds = new Set<string>();
  const seenCursors = new Set<string>();
  let before: string | undefined;

  while (true) {
    const page = await listAuditEngagementFeedback(engagementId, before, withRequestTimeout(signal));
    if (!sameMemberScope(page.access, access)) throw new ControlScopeError();
    for (const entry of page.entries) {
      if (seenIds.has(entry.id)) continue;
      seenIds.add(entry.id);
      entries.push(entry);
    }
    if (page.followUpStates) {
      for (const [id, state] of Object.entries(page.followUpStates)) {
        if (!(id in followUpStates)) followUpStates[id] = state;
      }
    }
    const next = page.nextBefore ?? undefined;
    if (!next || seenCursors.has(next)) break;
    seenCursors.add(next);
    before = next;
  }

  return { entries, followUpStates };
}

async function loadSharedChecks(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<LoadedSharedChecks> {
  const engagements = await listAllOpenReviewerEngagements(access, signal);
  if (engagements.length === 0) return { items: [], failedCount: 0 };

  const settled = await Promise.allSettled(
    engagements.map(async (engagement) => {
      const [detail, feedback] = await Promise.all([
        getAuditEngagement(engagement.id, withRequestTimeout(signal)),
        listAllEngagementFeedback(engagement.id, access, signal),
      ]);
      if (!sameMemberScope(detail.access, access)) {
        throw new ControlScopeError();
      }
      return { detail, feedback };
    }),
  );
  signal.throwIfAborted();

  let firstError: unknown;
  let failedCount = 0;
  let fulfilled = 0;
  const items: SharedCheckItem[] = [];

  for (const result of settled) {
    if (result.status === "rejected") {
      if (
        result.reason instanceof ControlScopeError
        || (isAuthError(result.reason) && !isRecordLevelForbiddenError(result.reason))
      ) {
        throw result.reason;
      }
      if (isNotFoundError(result.reason)) {
        continue;
      }
      failedCount += 1;
      if (firstError === undefined) firstError = result.reason;
      continue;
    }
    fulfilled += 1;
    const { detail, feedback } = result.value;
    if (!isOpenForReviewer(detail.engagement)) continue;
    const dispositions = latestDispositionsByTarget(feedback.entries);
    const statesById = feedback.followUpStates;
    for (const selection of detail.selections) {
      if (selection.kind !== "check") continue;
      const targetKey = feedbackSelectionKey(selection);
      const followUps = followUpsForTarget(feedback.entries, selection).map((entry) => ({
        ...entry,
        turnState:
          statesById[entry.id]
          ?? (entry.resolved
            ? "resolved"
            : entry.replyCount > 0
              ? "waiting_on_reviewer"
              : "waiting_on_operator"),
      }));
      items.push({
        key: `${detail.engagement.id}:${selection.checkId}:${selection.evidenceRevisionDigest}`,
        engagement: detail.engagement,
        selection,
        disposition: dispositions.get(targetKey),
        followUps,
      });
    }
  }

  if (fulfilled === 0 && firstError !== undefined) throw firstError;
  return { items, failedCount };
}

function checkSelectionStatus(selection: PinnedCheckSelection) {
  if (selection.withdrawnAt) return <LifecycleText kind="retention" state="withdrawn" />;
  if (selection.redactionMissing) return <LifecycleText kind="retention" state="restricted_export" />;
  if (selection.tombstonedAt && !selection.redacted) return <LifecycleText kind="retention" state="tombstoned" />;
  if (selection.status) return <CheckResultBadge result={selection.status} />;
  return null;
}

function rowFollowUpSummary(followUps: readonly SharedCheckFollowUp[]): string | null {
  const open = followUps.filter((fu) => fu.turnState !== "resolved");
  if (open.length === 0) return null;
  const answered = open.filter((fu) => fu.turnState === "waiting_on_reviewer").length;
  const waitingOp = open.length - answered;
  const parts: string[] = [];
  if (answered > 0) {
    parts.push(answered === 1 ? "1 answered follow-up" : `${answered} answered follow-ups`);
  }
  if (waitingOp > 0) {
    parts.push(waitingOp === 1 ? "1 follow-up awaiting operator" : `${waitingOp} follow-ups awaiting operator`);
  }
  return parts.join(" · ");
}

function checkLoadErrorText(error: unknown): string {
  if (isRecordLevelForbiddenError(error)) {
    return error.code === "audit_record_withdrawn"
      ? "Access to this record has been withdrawn."
      : "This engagement restricts connector check receipts to redacted derivatives, and no redacted derivative is available for this check yet.";
  }
  return "Could not load this shared check revision.";
}

/**
 * Reviewer `/evidence` workspace: lists checks pinned to the reviewer's open audit engagements and
 * renders the selected pinned revision with disposition and follow-up controls while keeping the
 * engagement's pinned-revision and redaction boundaries intact.
 */
export default function ReviewerSharedEvidence({
  access,
  requestedCheckId,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  requestedCheckId?: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const [selectedKey, setSelectedKey] = useState<string | undefined>(undefined);
  const [feedbackDrawer, setFeedbackDrawer] = useState<FeedbackDrawerKind>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  const queryKey = useMemo(
    () => ["audit-engagements", ...sessionScopeKey(access), "reviewer-shared-checks"] as const,
    [access],
  );

  const sharedQuery = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadSharedChecks(access, signal),
  });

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

  const activeItem = useMemo(() => {
    if (items.length === 0) return undefined;
    if (requestedCheckId) {
      if (selectedKey) {
        const pinnedMatch = items.find(
          (item) => item.key === selectedKey && item.selection.checkId === requestedCheckId,
        );
        if (pinnedMatch) return pinnedMatch;
      }
      return items.find((item) => item.selection.checkId === requestedCheckId);
    }
    if (selectedKey) {
      const match = items.find((item) => item.key === selectedKey);
      if (match) return match;
    }
    return items.find((item) => isReviewerInspectableSelection(item.selection)) ?? items[0];
  }, [items, requestedCheckId, selectedKey]);

  const missingRequestedCheck = Boolean(requestedCheckId && sharedQuery.isSuccess && !activeItem);
  const canInspectActive = Boolean(activeItem && isReviewerInspectableSelection(activeItem.selection));
  useRecordTitle(requestedCheckId ? activeItem?.selection.title : undefined);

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
      if (!activeItem) throw new Error("No shared check selected");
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

  const handleSelectItem = useCallback(
    (item: SharedCheckItem) => {
      setSelectedKey(item.key);
      setFeedbackDrawer(null);
      onNavigateSearch(openCheckSearch("?view=evidence", { id: item.selection.checkId }), { settled: true });
    },
    [onNavigateSearch],
  );

  const handleRefreshAll = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: ["audit-engagements", ...sessionScopeKey(access)] });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
  }, [access, queryClient]);

  if (sharedQuery.isPending) {
    return <WorkspacePending view="evidence" />;
  }

  if (sharedQuery.isError) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          title="Could not load shared checks"
          description="Shared audit engagement checks could not be retrieved. Try again."
          onRetry={() => void sharedQuery.refetch()}
        />
      </Page>
    );
  }

  const partialFailureNotice = failedCount > 0 ? (
    <PageFailure
      kind="refresh"
      title={failedCount === 1
        ? "One audit engagement could not be loaded"
        : `${failedCount} audit engagements could not be loaded`}
      onRetry={() => void sharedQuery.refetch()}
    />
  ) : undefined;

  if (items.length === 0) {
    if (requestedCheckId) {
      return (
        <Page type="register" notice={partialFailureNotice}>
          <EmptyState
            title="Check unavailable"
            description="This check could not be found in your open audit engagements."
            headingLevel={2}
            actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>}
          />
        </Page>
      );
    }
    return (
      <Page type="register" notice={partialFailureNotice}>
        <EmptyState
          title="No checks yet"
          description="Check results selected for your audit engagements appear here. An operator of this workspace shares them in an engagement."
          headingLevel={2}
        />
      </Page>
    );
  }

  const renderCheckLink = (item: SharedCheckItem, selected: boolean) => {
    const href = hrefForViewSearch(openCheckSearch("?view=evidence", { id: item.selection.checkId }));
    return (
      <Link
        href={href}
        weight="semibold"
        aria-current={selected ? "true" : undefined}
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          handleSelectItem(item);
        }}
      >
        {pinnedSelectionLabel(item.selection)}
      </Link>
    );
  };

  const renderCheckSupporting = (item: SharedCheckItem) => {
    const followUpSummary = rowFollowUpSummary(item.followUps);
    return (
      <TightStack>
        <InlineFacts
          items={[
            item.selection.repository,
            item.engagement.title,
          ]}
        />
        <InlineRow>
          {item.disposition ? (
            <DispositionText disposition={item.disposition.disposition} />
          ) : isReviewerInspectableSelection(item.selection) ? (
            <Text type="supporting" color="secondary">Needs review</Text>
          ) : null}
          {followUpSummary && (
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {followUpSummary}
            </Text>
          )}
        </InlineRow>
      </TightStack>
    );
  };

  const columns: TableColumn<SharedCheckItem>[] = [
    {
      key: "check",
      header: "Check",
      width: proportional(1, { minWidth: 160 }),
      renderCell: (item) => (
        <ItemLines
          lead={renderCheckLink(item, activeItem?.key === item.key)}
          supporting={renderCheckSupporting(item)}
        />
      ),
    },
    {
      key: "status",
      header: "Status",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (item) => checkSelectionStatus(item.selection),
    },
  ];

  const narrowColumns: TableColumn<SharedCheckItem>[] = [
    {
      key: "check",
      header: "Check",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (item) => (
        <ItemLines
          lead={renderCheckLink(item, activeItem?.key === item.key)}
          supporting={renderCheckSupporting(item)}
        >
          {checkSelectionStatus(item.selection)}
        </ItemLines>
      ),
    },
  ];

  const openFollowUps = activeItem?.followUps.filter((fu) => fu.turnState !== "resolved") ?? [];

  const listPane = (
    <Region
      title="Shared checks"
      headingId="shared-checks-heading"
      meta={
        <Text type="supporting" color="secondary" hasTabularNumbers>
          {items.length === 1 ? "1 check" : `${items.length} checks`}
        </Text>
      }
    >
      <RegisterTable
        kind="log"
        aria-labelledby="shared-checks-heading"
        data={items}
        idKey="key"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );

  const detailPane = missingRequestedCheck ? (
    <EmptyState
      title="Check unavailable"
      description="This check is not shared in your open audit engagements."
      headingLevel={2}
      actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>}
    />
  ) : activeItem ? (
    canInspectActive && checkQuery.isPending ? (
      <CheckDetailPending />
    ) : (
      <ContentStack>
        <PinnedEvidencePanel
          engagementId={activeItem.engagement.id}
          selection={activeItem.selection}
          pinnedSelection={activeItem.selection}
          checkEvidence={canInspectActive ? checkQuery.data : undefined}
          loading={canInspectActive && checkQuery.isPending}
          error={canInspectActive && checkQuery.isError ? checkLoadErrorText(checkQuery.error) : undefined}
          viewer={access}
          headingRef={headingRef}
          headerActions={
            canInspectActive && !checkQuery.isError ? (
              <ReviewerFeedbackForms onOpenMode={(mode) => setFeedbackDrawer(mode)} />
            ) : undefined
          }
          onRetry={() => void checkQuery.refetch()}
          onClearInvalid={() => onNavigateSearch(evidencePageSearch(null), { settled: true })}
          isInvalidItem={false}
        />

        <Divider />

        <Region
          title="Audit engagement"
          level={3}
          actions={
            <Link
              href={pinnedCheckEngagementHref(
                activeItem.engagement.id,
                activeItem.selection.checkId,
                activeItem.selection.evidenceRevisionDigest,
              )}
              hasUnderline
            >
              Open in engagement
            </Link>
          }
        >
          <InlineFacts
            items={[
              activeItem.engagement.title,
              activeItem.disposition && <DispositionText disposition={activeItem.disposition.disposition} />,
            ]}
          />
        </Region>

        {openFollowUps.length > 0 && (
          <>
            <Divider />
            <Region title="Follow-ups" level={3}>
              <Rows kind="log" aria-label="Open follow-ups on this check">
                {openFollowUps.map((fu) => (
                  <ListItem
                    key={fu.id}
                    align="start"
                    label={<FollowUpTurnStateText state={fu.turnState} />}
                    description={fu.prompt ? <WrittenText>{fu.prompt}</WrittenText> : undefined}
                    endContent={
                      <Link
                        href={engagementHref({
                          engagementId: activeItem.engagement.id,
                          section: "feedback",
                          followUpId: fu.id,
                        })}
                        hasUnderline
                      >
                        Open thread
                      </Link>
                    }
                  />
                ))}
              </Rows>
            </Region>
          </>
        )}
      </ContentStack>
    )
  ) : undefined;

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

  return (
    <Page type="split" notice={partialFailureNotice} overlays={overlays}>
      <SplitView
        list={listPane}
        detail={detailPane}
        detailKey={activeItem?.key ?? requestedCheckId}
        detailLabel="Selected check"
      />
    </Page>
  );
}
