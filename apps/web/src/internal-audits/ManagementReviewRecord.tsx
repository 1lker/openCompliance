import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  Page,
  PageFailure,
  Rows,
  TightStack,
} from "../ui/layout";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { RowWithAction } from "../ui/RowWithAction";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import {
  DECISION_CATEGORY_LABELS,
  MANAGEMENT_REVIEW_INPUT_BY_KEY,
  MANAGEMENT_REVIEW_INPUTS,
  SEVERITY_LABELS,
} from "./constants";
import {
  governanceKeys,
  managementReviewDetailQuery,
  useEveryGovernanceRecord,
  useGovernanceRevisionHistory,
} from "./queries";
import { reachesSection } from "../workspace-session/capabilities";
import { ManagementReviewRevisionItem } from "./RevisionHistoryEntries";
import {
  governanceHref,
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
  type ReviewRecordTab,
} from "./route";
import {
  AuditStatusText,
  NonconformityStatusText,
  ReviewActionStatusText,
  ReviewInputStatusText,
  ReviewStatusText,
} from "./StatusBadges";
import {
  completeManagementReview,
  completeManagementReviewAction,
  listInternalAudits,
  listManagementReviewRevisions,
  listNonconformities,
} from "./transport";
import {
  GovernanceApiError,
  type ManagementReview,
  type ManagementReviewDetail,
  type ManagementReviewInputKey,
  type PinnedGovernanceRead,
} from "./types";

const TABS: readonly ReviewRecordTab[] = ["inputs", "decisions", "history"];

function resolveTab(raw: string | null): ReviewRecordTab {
  return TABS.includes(raw as ReviewRecordTab) ? (raw as ReviewRecordTab) : "inputs";
}

function ManagementReviewHistory({
  access,
  review,
  linkedAudits,
  linkedNonconformities,
  pinned,
  revisionCount,
}: {
  access: WorkspaceAccess;
  review: ManagementReview;
  linkedAudits: readonly ManagementReviewDetail["linkedAudits"][number][];
  linkedNonconformities: readonly ManagementReviewDetail["linkedNonconformities"][number][];
  pinned?: PinnedGovernanceRead;
  revisionCount: number;
}) {
  const [page, setPage] = useState(1);
  const isScopedView = access.role === "reviewer" || Boolean(pinned?.engagementId);
  const pinnedRevision = pinned?.revision;
  const pinnedEngagementId = pinned?.engagementId;
  const pinnedScope = useMemo<PinnedGovernanceRead | undefined>(
    () => (pinnedRevision !== undefined || pinnedEngagementId
      ? {
          ...(pinnedRevision !== undefined ? { revision: pinnedRevision } : {}),
          ...(pinnedEngagementId ? { engagementId: pinnedEngagementId } : {}),
        }
      : undefined),
    [pinnedRevision, pinnedEngagementId],
  );
  const queryKey = useMemo(
    () => governanceKeys.reviewRevisions(access, review.id, pinnedScope),
    [access, review.id, pinnedScope],
  );
  const readRevisions = useCallback(
    (before: string | null, signal: AbortSignal) => listManagementReviewRevisions(access, review.id, before, signal, pinnedScope),
    [access, review.id, pinnedScope],
  );
  const revisions = useGovernanceRevisionHistory({
    queryKey,
    readRevisions,
    totalCount: revisionCount,
    pageNumber: page,
  });

  const needsAuditLookup = useMemo(() => {
    if (access.role !== "reviewer" && !reachesSection(access, "internalAuditsRegister")) return false;
    const known = new Set(linkedAudits.map((audit) => audit.id));
    return revisions.allRevisions.some((entry) => entry.internalAuditIds?.some((id) => !known.has(id)) ?? false);
  }, [access, linkedAudits, revisions.allRevisions]);

  const needsNonconformityLookup = useMemo(() => {
    const known = new Set(linkedNonconformities.map((nc) => nc.id));
    return revisions.allRevisions.some((entry) => entry.nonconformityIds?.some((id) => !known.has(id)) ?? false);
  }, [linkedNonconformities, revisions.allRevisions]);

  const readAudits = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listInternalAudits(access, { before }, signal).then((result) => ({
        items: result.audits,
        nextBefore: result.nextBefore,
      })),
    [access],
  );
  const readNonconformities = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listNonconformities(access, { before }, signal).then((result) => ({
        items: result.nonconformities,
        nextBefore: result.nextBefore,
      })),
    [access],
  );
  const auditsLookup = useEveryGovernanceRecord(
    governanceKeys.selectorAudits(access),
    readAudits,
    needsAuditLookup,
  );
  const nonconformitiesLookup = useEveryGovernanceRecord(
    governanceKeys.selectorNonconformities(access),
    readNonconformities,
    needsNonconformityLookup,
  );

  const auditLabels = useMemo(() => {
    const map = new Map<string, string>();
    for (const audit of auditsLookup.items) map.set(audit.id, `IA-${audit.id} · ${audit.title}`);
    for (const audit of linkedAudits) map.set(audit.id, `IA-${audit.id} · ${audit.title}`);
    return map;
  }, [auditsLookup.items, linkedAudits]);

  const nonconformityLabels = useMemo(() => {
    const map = new Map<string, string>();
    for (const nc of nonconformitiesLookup.items) map.set(nc.id, `NC-${nc.id} · ${nc.title}`);
    for (const nc of linkedNonconformities) map.set(nc.id, `NC-${nc.id} · ${nc.title}`);
    return map;
  }, [linkedNonconformities, nonconformitiesLookup.items]);

  return (
    <Region title="Revision history" meta={`${revisionCount}`}>
      {revisions.status === "unavailable" ? (
        <PageFailure kind="denied" title="Revision history is not available" />
      ) : (
        <ContentStack>
          {revisions.status === "error" && (
            <PageFailure
              kind={revisions.loaded ? "refresh" : "load"}
              announcement="alert"
              title="Could not load revision history"
              description={revisions.loaded ? "Showing loaded revisions." : undefined}
              onRetry={revisions.retry}
            />
          )}
          {(!revisions.loaded && revisions.busy) || (revisions.isDraining && revisions.revisions.length === 0) ? (
            <RegionSkeleton label="Loading revision history" rows={2} />
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <Rows kind="log" aria-label="Management review revisions">
                {(() => {
                  const displayed = revisions.revisions.length > 0 ? revisions.revisions : [review];
                  const byRev = new Map<number, ManagementReview>();
                  for (const entry of revisions.allRevisions) byRev.set(entry.revision, entry);
                  byRev.set(review.revision, review);
                  return displayed.map((rev) => (
                    <ManagementReviewRevisionItem
                      key={rev.revision}
                      rev={rev}
                      previous={byRev.get(rev.revision - 1)}
                      auditLabels={auditLabels}
                      nonconformityLabels={nonconformityLabels}
                      isScopedView={isScopedView}
                    />
                  ));
                })()}
              </Rows>
              {revisions.totalPages > 1 && (
                <Pagination
                  label="Management review revision pages"
                  page={page}
                  totalPages={revisions.totalPages}
                  isDisabled={revisions.busy}
                  onChange={setPage}
                />
              )}
            </>
          ) : revisions.loaded && page > 1 && revisions.totalCount > 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No revisions on this page"
              description="The revision history changed since this page was read."
              actions={<Button label="Go to first page" variant="secondary" onClick={() => setPage(1)} />}
            />
          ) : null}
        </ContentStack>
      )}
    </Region>
  );
}

/**
 * Full record page for one management review (DESIGN.md pattern 1, 960px column, no bordered panels).
 * Enforces Acc 1: "Mark complete" validates and surfaces any incomplete clause 9.3.2 inputs via Banner.
 * Visibly covers all 4 mandatory outputs (continual improvement, ISMS/scope/policy/SoA changes,
 * resource allocations with owners & due dates, and date/attendees/completion sign-off).
 */
export default function ManagementReviewRecord({
  access,
  reviewId,
  pinned,
  rawTab,
  operator,
  overlays,
  onBack,
  onTab,
  onEdit,
  onEditInput,
  onAddDecision,
  onAddAction,
  onChanged,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  reviewId: string;
  pinned?: PinnedGovernanceRead;
  rawTab: string | null;
  operator: boolean;
  overlays?: ReactNode;
  onBack: () => void;
  onTab: (tab: ReviewRecordTab) => void;
  onEdit: (detail: ManagementReviewDetail) => void;
  onEditInput: (detail: ManagementReviewDetail, inputKey: ManagementReviewInputKey) => void;
  onAddDecision: (detail: ManagementReviewDetail) => void;
  onAddAction: (detail: ManagementReviewDetail) => void;
  onChanged: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const tab = resolveTab(rawTab);
  const pinnedEngagementId = pinned?.engagementId;
  const isPinned = Boolean(pinned?.revision !== undefined || pinnedEngagementId);
  const canMutate = operator && !isPinned;
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [completing, setCompleting] = useState(false);
  const [completeError, setCompleteError] = useState<{ title: string; description?: string } | null>(null);
  const [completingActionId, setCompletingActionId] = useState<string | null>(null);
  const completeRequestId = useRef(createRequestId("mcomp"));
  const mutationControllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => mutationControllerRef.current?.abort(), []);

  const detailQuery = useQuery(managementReviewDetailQuery(access, reviewId, pinned));

  const detail = detailQuery.data;
  const review = detail?.review;
  useRecordTitle(review?.title);

  useEffect(() => {
    if (review?.id) headingRef.current?.focus();
  }, [review?.id]);

  useEffect(() => {
    setCompleteError(null);
  }, [review?.revision]);

  const listHref = governanceHref({ section: "reviews" });
  const crumbs = (
    <Breadcrumbs label="Management review navigation">
      <BreadcrumbItem
        href={listHref}
        onClick={(event) => {
          event.preventDefault();
          onBack();
        }}
      >
        Management reviews
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{review?.title ?? "Management review"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  async function handleComplete(current: ManagementReviewDetail) {
    if (completing) return;
    const controller = new AbortController();
    mutationControllerRef.current = controller;
    setCompleting(true);
    setCompleteError(null);
    try {
      await completeManagementReview(
        access,
        current.review.id,
        current.review.revision,
        completeRequestId.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      completeRequestId.current = createRequestId("mcomp");
      onChanged("Management review marked complete.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "management_review_inputs_incomplete") {
          const names = (failure.missingInputKeys as readonly ManagementReviewInputKey[])
            .map((key) => MANAGEMENT_REVIEW_INPUT_BY_KEY[key]?.topic ?? key);
          setCompleteError({
            title: names.length > 0
              ? `${names.length} required ${names.length === 1 ? "topic is" : "topics are"} still pending`
              : "Complete required review topics first",
            description: names.length > 0
              ? names.join(" · ")
              : "Address each required topic or mark it not applicable with a reason before completing.",
          });
          return;
        }
        if (failure.code === "management_review_attendees_required") {
          setCompleteError({
            title: "Cannot mark management review complete",
            description: "Record at least one meeting attendee before marking this review complete.",
          });
          return;
        }
        if (failure.code === "stale_revision") {
          setCompleteError({
            title: "Management review changed",
            description: "Refresh this page to load the latest revision before completing.",
          });
          return;
        }
      }
      setCompleteError({
        title: "Could not mark management review complete",
        description: "Try again.",
      });
    } finally {
      if (!controller.signal.aborted) setCompleting(false);
    }
  }

  async function handleCompleteAction(current: ManagementReviewDetail, actionId: string) {
    if (completingActionId) return;
    const controller = new AbortController();
    mutationControllerRef.current = controller;
    setCompletingActionId(actionId);
    try {
      await completeManagementReviewAction(
        access,
        current.review.id,
        actionId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      onChanged("Review action marked completed.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setCompleteError({ title: "Could not update review action", description: "Try again." });
    } finally {
      if (!controller.signal.aborted) setCompletingActionId(null);
    }
  }

  if (detailQuery.error instanceof ApiError && detailQuery.error.status === 404) {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Management review not found"
            description="It may not exist or may not be shared with you."
            actions={<Button label="Back to management reviews" variant="secondary" onClick={onBack} />}
          />
        </ContentStack>
      </Page>
    );
  }

  if (!detail || !review) {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          {detailQuery.isError ? (
            <PageFailure
              kind="load"
              title="Could not load management review"
              onRetry={() => void detailQuery.refetch()}
            />
          ) : (
            <PageSkeleton kind="record" label="Loading management review" />
          )}
        </ContentStack>
      </Page>
    );
  }

  const coveredCount = review.addressedCount + review.notApplicableCount;
  const isDraft = review.status === "draft";
  const readyToComplete = isDraft && coveredCount >= MANAGEMENT_REVIEW_INPUTS.length && review.attendees.length > 0;

  const noticeItems = [
    isPinned ? (
      <InlineRow key="pinned">
        <Text color="secondary">
          Viewing pinned revision {review.revision} in read-only mode.
        </Text>
        <Link href={managementReviewHref(review.id)} hasUnderline>
          View latest revision
        </Link>
      </InlineRow>
    ) : null,
    completeError ? (
      <Banner
        key="complete-error"
        status="error"
        role="alert"
        title={completeError.title}
        description={completeError.description}
      />
    ) : null,
    detailQuery.isError ? (
      <PageFailure
        key="refresh"
        kind="refresh"
        title="Management review could not be refreshed"
        description="Showing the last loaded revision."
        onRetry={() => void detailQuery.refetch()}
      />
    ) : null,
  ].filter(Boolean);

  const tabs = (
    <TabList
      value={tab}
      onChange={(value) => onTab(value as ReviewRecordTab)}
      aria-label="Management review sections"
    >
      <Tab
        value="inputs"
        label="Inputs"
        endContent={<Text type="supporting">{coveredCount}/{MANAGEMENT_REVIEW_INPUTS.length}</Text>}
      />
      <Tab
        value="decisions"
        label="Decisions & actions"
        endContent={<Text type="supporting">{review.decisions.length + detail.actions.length}</Text>}
      />
      <Tab value="history" label="History" endContent={<Text type="supporting">{detail.revisionCount}</Text>} />
    </TabList>
  );

  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Meeting date">
        {review.status === "completed"
          ? <DateText value={review.reviewDate} />
          : <DueText date={review.reviewDate} state={review.overdue ? "overdue" : "none"} />}
      </MetadataListItem>
      <MetadataListItem label="Attendees">
        <Text hasTabularNumbers>{review.attendees.length}</Text>
      </MetadataListItem>
      {review.completedAt && review.completedBy && (
        <MetadataListItem label="Sign-off">
          <Person person={review.completedBy} inline />
        </MetadataListItem>
      )}
    </Facts>
  );

  const headerMenu = (
    <PageHeaderMenu
      label={`More actions for ${review.title}`}
      items={[
        { label: "Add decision", onClick: () => onAddDecision(detail) },
        { label: "Add action", onClick: () => onAddAction(detail) },
      ]}
    />
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={review.title}
      status={<ReviewStatusText status={review.status} />}
      description={isPinned
        ? `MR-${review.id} · Pinned revision ${review.revision}`
        : `MR-${review.id} · Revision ${review.revision}`}
      headingRef={headingRef}
      primaryAction={canMutate && isDraft ? (
        readyToComplete ? (
          <Button
            label="Mark complete"
            variant="primary"
            isLoading={completing}
            onClick={() => void handleComplete(detail)}
          />
        ) : (
          <Button label="Edit draft" variant="primary" onClick={() => onEdit(detail)} />
        )
      ) : undefined}
      secondaryActions={canMutate && isDraft ? (
        <>
          {readyToComplete ? (
            <Button label="Edit draft" variant="secondary" onClick={() => onEdit(detail)} />
          ) : (
            <Button
              label="Mark complete"
              variant="secondary"
              isLoading={completing}
              onClick={() => void handleComplete(detail)}
            />
          )}
          {headerMenu}
        </>
      ) : undefined}
      tabs={tabs}
      notice={noticeItems.length > 0 ? <ContentStack>{noticeItems}</ContentStack> : undefined}
      facts={tab === "inputs" ? facts : undefined}
      overlays={overlays}
    >
      {tab === "inputs" && (
        <>
          <Region title="Required review topics" meta={`${coveredCount} of ${MANAGEMENT_REVIEW_INPUTS.length} covered`}>
            <Rows aria-label="Management review inputs">
              {MANAGEMENT_REVIEW_INPUTS.map((canonical) => {
                const entry = review.inputs.find((item) => item.key === canonical.key);
                const status = entry?.status ?? "pending";
                const summaryNode = (
                  <TightStack>
                    <InlineRow>
                      <Text type="label">{canonical.order}. {canonical.topic}</Text>
                      <ReviewInputStatusText status={status} />
                    </InlineRow>
                    {status === "addressed" && entry?.summary && (
                      <WrittenText as="p">{entry.summary}</WrittenText>
                    )}
                    {status === "not_applicable" && entry?.notApplicableReason && (
                      <WrittenText as="p">{entry.notApplicableReason}</WrittenText>
                    )}
                    {status === "pending" && (
                      <Text color="secondary">Not addressed yet</Text>
                    )}
                  </TightStack>
                );
                return (
                  <ListItem
                    key={canonical.key}
                    label={canMutate && isDraft ? (
                      <RowWithAction
                        summary={summaryNode}
                        action={(
                          <Button
                            label="Edit"
                            aria-label={`Edit ${canonical.topic}`}
                            variant="ghost"
                            onClick={() => onEditInput(detail, canonical.key)}
                          />
                        )}
                      />
                    ) : summaryNode}
                  />
                );
              })}
            </Rows>
          </Region>

          <Region title="Attendees and sign-off" meta={`${review.attendees.length}`}>
            <ContentStack>
              {review.attendees.length === 0 ? (
                <Text color="secondary">No attendees recorded yet.</Text>
              ) : (
                <Rows aria-label="Meeting attendees">
                  {review.attendees.map((attendee, index) => (
                    <ListItem
                      key={`${attendee.name}:${index}`}
                      label={attendee.name}
                      description={attendee.roleTitle}
                    />
                  ))}
                </Rows>
              )}
              {review.summary && (
                <TightStack>
                  <Text type="label" color="secondary">Summary</Text>
                  <WrittenText as="p">{review.summary}</WrittenText>
                </TightStack>
              )}
              {review.completedAt && (
                <InlineFacts>
                  <InlineFact>Signed off by {review.completedBy ? personName(review.completedBy) : "Operator"}</InlineFact>
                  <InlineFact><DateText value={review.completedAt} withTime /></InlineFact>
                </InlineFacts>
              )}
            </ContentStack>
          </Region>

          <Region title="Linked internal audits" meta={`${detail.linkedAudits.length}`}>
            {detail.linkedAudits.length === 0 ? (
              <Text color="secondary">No internal audits linked to this review.</Text>
            ) : (
              <Rows aria-label="Linked internal audits">
                {detail.linkedAudits.map((audit) => (
                  <ListItem
                    key={audit.id}
                    label={(
                      <InlineRow>
                        <Link href={internalAuditHref(audit.id, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}>
                          {audit.title}
                        </Link>
                        <AuditStatusText status={audit.status} />
                      </InlineRow>
                    )}
                    description={(
                      <InlineFacts>
                        <InlineFact>IA-{audit.id}</InlineFact>
                        <InlineFact>
                          {audit.auditDate
                            ? <>Held <DateText value={audit.auditDate} /></>
                            : <>Planned <DateText value={audit.plannedDate} /></>}
                        </InlineFact>
                      </InlineFacts>
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>

          <Region title="Linked corrective actions" meta={`${detail.linkedNonconformities.length}`}>
            {detail.linkedNonconformities.length === 0 ? (
              <Text color="secondary">No corrective actions linked to this review.</Text>
            ) : (
              <Rows aria-label="Linked corrective actions">
                {detail.linkedNonconformities.map((nc) => (
                  <ListItem
                    key={nc.id}
                    label={(
                      <InlineRow>
                        <Link href={nonconformityHref(nc.id, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}>
                          {nc.title}
                        </Link>
                        <NonconformityStatusText status={nc.status} />
                      </InlineRow>
                    )}
                    description={(
                      <InlineFacts>
                        <InlineFact>NC-{nc.id}</InlineFact>
                        <InlineFact>{SEVERITY_LABELS[nc.severity]}</InlineFact>
                        <InlineFact>Due <DateText value={nc.dueOn} /></InlineFact>
                      </InlineFacts>
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>
        </>
      )}

      {tab === "decisions" && (
        <>
          <Region
            title="Recorded decisions"
            meta={`${review.decisions.length}`}
            actions={canMutate && isDraft
              ? <Button label="Add decision" variant="secondary" onClick={() => onAddDecision(detail)} />
              : undefined}
          >
            {review.decisions.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No decisions recorded"
                description={canMutate && isDraft
                  ? "Record leadership decisions on continual improvement, program changes, or resource allocations."
                  : "No decisions were recorded for this management review."}
              />
            ) : (
              <Rows aria-label="Recorded decisions">
                {review.decisions.map((decision, idx) => (
                  <ListItem
                    key={`${decision.category}:${idx}`}
                    label={DECISION_CATEGORY_LABELS[decision.category]}
                    description={<WrittenText as="p">{decision.summary}</WrittenText>}
                  />
                ))}
              </Rows>
            )}
          </Region>

          <Region
            title="Assigned actions"
            meta={`${detail.actions.length}`}
            actions={canMutate
              ? <Button label="Add action" variant="secondary" onClick={() => onAddAction(detail)} />
              : undefined}
          >
            {detail.actions.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No actions assigned"
                description={canMutate
                  ? "Assign follow-up actions with named owners and due dates."
                  : "No actions were recorded for this management review."}
              />
            ) : (
              <Rows aria-label="Management review actions">
                {detail.actions.map((action) => (
                  <ListItem
                    key={action.id}
                    label={(
                      <RowWithAction
                        summary={(
                          <TightStack>
                            <InlineRow>
                              <Text type="label">{action.title}</Text>
                              <ReviewActionStatusText status={action.status} />
                            </InlineRow>
                            <InlineRow>
                              <Person person={action.owner} secondary="Owner" inline />
                              {action.status === "open" ? (
                                <DueText
                                  date={action.dueOn}
                                  state={action.overdue ? "overdue" : "none"}
                                  prefix="Due"
                                />
                              ) : action.completedAt ? (
                                <Text type="supporting" color="secondary">
                                  Completed <DateText value={action.completedAt} withTime />
                                </Text>
                              ) : null}
                            </InlineRow>
                            {action.description && <WrittenText as="p">{action.description}</WrittenText>}
                          </TightStack>
                        )}
                        action={canMutate && action.status === "open" ? (
                          <Button
                            label="Mark completed"
                            variant="ghost"
                            isLoading={completingActionId === action.id}
                            onClick={() => void handleCompleteAction(detail, action.id)}
                          />
                        ) : undefined}
                      />
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>
        </>
      )}

      {tab === "history" && (
        <ManagementReviewHistory
          key={`${review.id}:${pinned?.revision ?? ""}:${pinned?.engagementId ?? ""}`}
          access={access}
          review={review}
          linkedAudits={detail.linkedAudits}
          linkedNonconformities={detail.linkedNonconformities}
          pinned={pinned}
          revisionCount={detail.revisionCount}
        />
      )}
    </Page>
  );
}
