import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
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
  FollowUpTurnState,
  PinnedSelection,
} from "../audit-engagements/types";
import { ControlScopeError } from "../controls/transport";
import { isTransientFailure } from "../data/queryClient";
import { myWorkKeys } from "../my-work/queries";
import { hrefForViewSearch } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useRecordTitle } from "../ui/documentTitle";
import {
  ContentStack,
  InlineFacts,
  InlineRow,
  Page,
  PageFailure,
  Rows,
  SplitView,
  TightStack,
} from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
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

async function loadSharedChecks(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<SharedCheckItem[]> {
  const engagements = await listAllOpenReviewerEngagements(access, signal);
  if (engagements.length === 0) return [];

  const settled = await Promise.allSettled(
    engagements.map(async (engagement) => {
      const [detail, feedback] = await Promise.all([
        getAuditEngagement(engagement.id, withRequestTimeout(signal)),
        listAuditEngagementFeedback(engagement.id, undefined, withRequestTimeout(signal)),
      ]);
      if (!sameMemberScope(detail.access, access) || !sameMemberScope(feedback.access, access)) {
        throw new ControlScopeError();
      }
      return { detail, feedback };
    }),
  );
  signal.throwIfAborted();

  let firstTransient: unknown;
  let fulfilled = 0;
  const items: SharedCheckItem[] = [];

  for (const result of settled) {
    if (result.status === "rejected") {
      if (isAuthError(result.reason) || result.reason instanceof ControlScopeError) {
        throw result.reason;
      }
      if (firstTransient === undefined && isTransientFailure(result.reason)) {
        firstTransient = result.reason;
      }
      continue;
    }
    fulfilled += 1;
    const { detail, feedback } = result.value;
    if (!isOpenForReviewer(detail.engagement)) continue;
    const dispositions = latestDispositionsByTarget(feedback.entries);
    const statesById = feedback.followUpStates ?? {};
    for (const selection of detail.selections) {
      if (selection.kind !== "check" || !isReviewerInspectableSelection(selection)) continue;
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

  if (fulfilled === 0 && firstTransient !== undefined) throw firstTransient;
  return items;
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
    else if (isAuthError(error)) onAccessChangeRef.current(error);
  }, [sharedQuery.error]);

  const items = sharedQuery.data ?? [];

  const activeItem = useMemo(() => {
    if (items.length === 0) return undefined;
    if (requestedCheckId) {
      return items.find((item) => item.selection.checkId === requestedCheckId);
    }
    return items[0];
  }, [items, requestedCheckId]);

  const missingRequestedCheck = Boolean(requestedCheckId && sharedQuery.isSuccess && !activeItem);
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
    enabled: Boolean(activeItem),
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
    if (error instanceof ControlScopeError) onAccessChangeRef.current();
    else if (isAuthError(error)) onAccessChangeRef.current(error);
    else if (isNotFoundError(error)) {
      void queryClient.invalidateQueries({ queryKey });
    }
  }, [checkQuery.error, queryClient, queryKey]);

  const handleSelectItem = useCallback(
    (item: SharedCheckItem) => {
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

  if (items.length === 0) {
    if (requestedCheckId) {
      return (
        <Page type="register">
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
      <Page type="register">
        <EmptyState
          title="No checks yet"
          description="Check results selected for your audit engagements appear here. An operator of this workspace shares them in an engagement."
          headingLevel={2}
        />
      </Page>
    );
  }

  const openFollowUps = activeItem?.followUps.filter((fu) => fu.turnState !== "resolved") ?? [];

  const listPane = (
    <ContentStack as="section" aria-labelledby="shared-checks-heading">
      <InlineRow justify="between" vAlign="center">
        <Heading level={2} id="shared-checks-heading">Shared checks</Heading>
        <Text type="supporting" color="secondary" hasTabularNumbers>
          {items.length === 1 ? "1 check" : `${items.length} checks`}
        </Text>
      </InlineRow>
      <Rows aria-label="Checks shared in open audit engagements">
        {items.map((item) => {
          const isSelected = activeItem?.key === item.key;
          const href = hrefForViewSearch(openCheckSearch("?view=evidence", { id: item.selection.checkId }));
          const openCount = item.followUps.filter((fu) => fu.turnState !== "resolved").length;
          return (
            <ListItem
              key={item.key}
              align="start"
              label={
                <Link
                  href={href}
                  aria-current={isSelected ? "true" : undefined}
                  onClick={(event) => {
                    if (!isPlainLinkClick(event)) return;
                    event.preventDefault();
                    handleSelectItem(item);
                  }}
                >
                  {pinnedSelectionLabel(item.selection)}
                </Link>
              }
              description={
                <TightStack>
                  <InlineFacts
                    items={[
                      item.selection.repository,
                      item.engagement.title,
                    ]}
                  />
                  <InlineRow>
                    {item.selection.status && <CheckResultBadge result={item.selection.status} />}
                    {item.disposition ? (
                      <DispositionText disposition={item.disposition.disposition} />
                    ) : (
                      <Text type="supporting" color="secondary">Needs review</Text>
                    )}
                    {openCount > 0 && (
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        {openCount === 1 ? "1 open follow-up" : `${openCount} open follow-ups`}
                      </Text>
                    )}
                  </InlineRow>
                </TightStack>
              }
            />
          );
        })}
      </Rows>
    </ContentStack>
  );

  const detailPane = missingRequestedCheck ? (
    <EmptyState
      title="Check unavailable"
      description="This check is not shared in your open audit engagements."
      headingLevel={2}
      actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>}
    />
  ) : activeItem ? (
    checkQuery.isPending ? (
      <CheckDetailPending />
    ) : (
      <ContentStack>
        <InlineRow justify="between" vAlign="center">
          <InlineFacts
            items={[
              activeItem.engagement.title,
              activeItem.disposition && <DispositionText disposition={activeItem.disposition.disposition} />,
            ]}
          />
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
        </InlineRow>

        {openFollowUps.length > 0 && (
          <Rows aria-label="Open follow-ups on this check">
            {openFollowUps.map((fu) => (
              <ListItem
                key={fu.id}
                align="start"
                label={
                  <LifecycleText
                    kind="follow_up"
                    state={fu.turnState === "waiting_on_reviewer" ? "responded" : "open"}
                    detail={fu.turnState === "waiting_on_reviewer" ? "Waiting on reviewer" : "Waiting on operator"}
                  />
                }
                description={fu.prompt ? <Text color="secondary">{fu.prompt}</Text> : undefined}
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
        )}

        <PinnedEvidencePanel
          engagementId={activeItem.engagement.id}
          selection={activeItem.selection}
          pinnedSelection={activeItem.selection}
          checkEvidence={checkQuery.data}
          loading={checkQuery.isPending}
          error={checkQuery.isError ? "Could not load this shared check revision." : undefined}
          viewer={access}
          headingRef={headingRef}
          headerActions={
            <ReviewerFeedbackForms onOpenMode={(mode) => setFeedbackDrawer(mode)} />
          }
          onRetry={() => void checkQuery.refetch()}
          onClearInvalid={() => onNavigateSearch(evidencePageSearch(null), { settled: true })}
          isInvalidItem={false}
        />
      </ContentStack>
    )
  ) : undefined;

  const overlays = activeItem ? (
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
    <Page type="split" overlays={overlays}>
      <SplitView
        list={listPane}
        detail={detailPane}
        detailKey={activeItem?.key ?? requestedCheckId}
        detailLabel="Selected check"
      />
    </Page>
  );
}
