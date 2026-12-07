import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout } from "@astryxdesign/core/Layout";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { withRequestTimeout } from "../requestTimeout";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { PageHeader, PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { RowWithAction } from "../ui/RowWithAction";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import {
  DECISION_CATEGORY_LABELS,
  MANAGEMENT_REVIEW_INPUT_BY_KEY,
  MANAGEMENT_REVIEW_INPUTS,
  MANDATORY_REVIEW_OUTPUTS,
  SEVERITY_LABELS,
} from "./constants";
import { governanceKeys, managementReviewDetailQuery, useGovernanceRevisionHistory } from "./queries";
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
import { completeManagementReview, completeManagementReviewAction, listManagementReviewRevisions } from "./transport";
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
  pinned,
  revisionCount,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  review: ManagementReview;
  pinned?: PinnedGovernanceRead;
  revisionCount: number;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [page, setPage] = useState(1);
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
    onAccessChange,
  });

  return (
    <Region title="Revision history" meta={`${revisionCount}`}>
      {revisions.status === "unavailable" ? (
        <Banner status="warning" role="alert" title="Revision history is not available" />
      ) : (
        <VStack gap={3}>
          {revisions.status === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Could not load revision history"
              description={revisions.loaded ? "Showing loaded revisions." : undefined}
              endContent={<Button label="Retry" variant="secondary" onClick={revisions.retry} />}
            />
          )}
          {(!revisions.loaded && revisions.busy) || (revisions.isDraining && revisions.revisions.length === 0) ? (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading revision history">
              {[0, 1].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <List aria-label="Management review revisions" hasDividers edge="flush">
                {(revisions.revisions.length > 0 ? revisions.revisions : [review]).map((rev) => (
                  <ListItem
                    key={rev.revision}
                    label={(
                      <HStack gap={2} vAlign="center" wrap="wrap">
                        <Text type="label">Revision {rev.revision}</Text>
                        <ReviewStatusText status={rev.status} />
                      </HStack>
                    )}
                    description={(
                      <Text type="supporting" color="secondary" className="oc-facts-line">
                        <Fact>{rev.revisedBy ? personName(rev.revisedBy) : "Recorded"}</Fact>
                        <Fact><DateText value={rev.revisedAt} withTime /></Fact>
                        <Fact>{rev.addressedCount + rev.notApplicableCount} of {MANAGEMENT_REVIEW_INPUTS.length} inputs covered</Fact>
                      </Text>
                    )}
                  />
                ))}
              </List>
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
        </VStack>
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
  onBack,
  onTab,
  onEdit,
  onAddAction,
  onChanged,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  reviewId: string;
  pinned?: PinnedGovernanceRead;
  rawTab: string | null;
  operator: boolean;
  onBack: () => void;
  onTab: (tab: ReviewRecordTab) => void;
  onEdit: (detail: ManagementReviewDetail) => void;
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

  useEffect(() => {
    const err = detailQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [detailQuery.error, onAccessChange]);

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
            title: "Cannot mark management review complete",
            description: names.length > 0
              ? `Address or mark not applicable with a reason before completing: ${names.join("; ")}.`
              : "Every required input must be addressed or marked not applicable with a reason before completing.",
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
      <Layout height="auto" contentWidth={960} padding={0}>
        <VStack gap={6} maxWidth={960}>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Management review not found"
            description="It may not exist or may not be shared with you."
            actions={<Button label="Back to management reviews" variant="secondary" onClick={onBack} />}
          />
        </VStack>
      </Layout>
    );
  }

  if (!detail || !review) {
    return (
      <Layout height="auto" contentWidth={960} padding={0}>
        <VStack gap={6} maxWidth={960}>
          {crumbs}
          {detailQuery.isError ? (
            <Banner
              status="error"
              role="alert"
              title="Could not load management review"
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
            />
          ) : (
            <VStack gap={3} role="status" aria-busy="true" aria-label="Loading management review">
              <Skeleton height="var(--spacing-8)" width="45%" />
              <Skeleton height="var(--spacing-12)" width="100%" />
              <Skeleton height="var(--spacing-12)" width="100%" />
            </VStack>
          )}
        </VStack>
      </Layout>
    );
  }

  const coveredCount = review.addressedCount + review.notApplicableCount;
  const isDraft = review.status === "draft";

  return (
    <Layout height="auto" contentWidth={960} padding={0}>
      <VStack gap={6} maxWidth={960}>
          <VStack gap={3}>
            {crumbs}
            <PageHeader
              title={review.title}
              description={isPinned
                ? `MR-${review.id} · Pinned revision ${review.revision}`
                : `MR-${review.id} · Revision ${review.revision}`}
              headingRef={headingRef}
              primaryAction={canMutate && isDraft ? (
                <Button
                  label="Mark complete"
                  variant="primary"
                  isLoading={completing}
                  onClick={() => void handleComplete(detail)}
                />
              ) : undefined}
              secondaryActions={canMutate && isDraft ? (
                <>
                  <Button label="Edit draft" variant="secondary" onClick={() => onEdit(detail)} />
                  <PageHeaderMenu
                    label={`More actions for ${review.title}`}
                    items={[{ label: "Add action", onClick: () => onAddAction(detail) }]}
                  />
                </>
              ) : undefined}
            />
            {isPinned && (
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Text color="secondary">
                  Viewing pinned revision {review.revision} in read-only mode.
                </Text>
                <Link href={managementReviewHref(review.id)} hasUnderline>
                  View latest revision
                </Link>
              </HStack>
            )}
          </VStack>

          {completeError && (
            <Banner
              status="error"
              role="alert"
              title={completeError.title}
              description={completeError.description}
            />
          )}

          {detailQuery.isError && (
            <Banner
              status="warning"
              role="status"
              title="Management review could not be refreshed"
              description="Showing the last loaded revision."
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
            />
          )}

          <MetadataList
            orientation="vertical"
            columns="multi"
            label={{ position: "top" }}
          >
            <MetadataListItem label="Status">
              <ReviewStatusText status={review.status} />
            </MetadataListItem>
            <MetadataListItem label="Meeting date">
              {review.status === "completed"
                ? <DateText value={review.reviewDate} />
                : <DueText date={review.reviewDate} state={review.overdue ? "overdue" : "none"} />}
            </MetadataListItem>
            <MetadataListItem label="Inputs covered">
              <Text hasTabularNumbers>{coveredCount} of {MANAGEMENT_REVIEW_INPUTS.length}</Text>
            </MetadataListItem>
            <MetadataListItem label="Attendees">
              <Text hasTabularNumbers>{review.attendees.length}</Text>
            </MetadataListItem>
            <MetadataListItem label="Sign-off">
              {review.completedAt && review.completedBy ? (
                <Person person={review.completedBy} inline />
              ) : (
                <Text color="secondary">Draft</Text>
              )}
            </MetadataListItem>
          </MetadataList>

          <TabList
            value={tab}
            onChange={(value) => onTab(value as ReviewRecordTab)}
            hasDivider
            aria-label="Management review sections"
          >
            <Tab
              value="inputs"
              label="Inputs"
              endContent={<Text type="supporting">{coveredCount}/{MANAGEMENT_REVIEW_INPUTS.length}</Text>}
            />
            <Tab
              value="decisions"
              label="Decisions"
              endContent={<Text type="supporting">{review.decisions.length + detail.actions.length}</Text>}
            />
            <Tab value="history" label="History" endContent={<Text type="supporting">{detail.revisionCount}</Text>} />
          </TabList>

          {tab === "inputs" && (
            <VStack gap={6}>
              <Region title="Required clause 9.3.2 inputs" meta={`${coveredCount} of ${MANAGEMENT_REVIEW_INPUTS.length} covered`}>
                <List aria-label="Management review inputs" hasDividers edge="flush">
                  {MANAGEMENT_REVIEW_INPUTS.map((canonical) => {
                    const entry = review.inputs.find((item) => item.key === canonical.key);
                    const status = entry?.status ?? "pending";
                    return (
                      <ListItem
                        key={canonical.key}
                        label={(
                          <HStack gap={2} vAlign="center" wrap="wrap">
                            <Text type="label">{canonical.order}. {canonical.topic}</Text>
                            <ReviewInputStatusText status={status} />
                          </HStack>
                        )}
                        description={(
                          <VStack gap={1}>
                            {status === "addressed" && entry?.summary && (
                              <WrittenText as="p">{entry.summary}</WrittenText>
                            )}
                            {status === "not_applicable" && entry?.notApplicableReason && (
                              <WrittenText as="p">{entry.notApplicableReason}</WrittenText>
                            )}
                            {status === "pending" && (
                              <Text color="secondary">
                                Not addressed yet. {canonical.guidance}
                              </Text>
                            )}
                          </VStack>
                        )}
                      />
                    );
                  })}
                </List>
              </Region>

              <Divider />

              <Region title="Attendees and sign-off" meta={`${review.attendees.length}`}>
                <VStack gap={4}>
                  {review.attendees.length === 0 ? (
                    <Text color="secondary">No attendees recorded yet.</Text>
                  ) : (
                    <List aria-label="Meeting attendees" hasDividers edge="flush">
                      {review.attendees.map((attendee, index) => (
                        <ListItem
                          key={`${attendee.name}:${index}`}
                          label={attendee.name}
                          description={attendee.roleTitle}
                        />
                      ))}
                    </List>
                  )}
                  {review.summary && (
                    <VStack gap={1}>
                      <Text type="label" color="secondary">Summary</Text>
                      <WrittenText as="p">{review.summary}</WrittenText>
                    </VStack>
                  )}
                  {review.completedAt && (
                    <Text type="supporting" color="secondary" className="oc-facts-line">
                      <Fact>Signed off by {review.completedBy ? personName(review.completedBy) : "Operator"}</Fact>
                      <Fact><DateText value={review.completedAt} withTime /></Fact>
                    </Text>
                  )}
                </VStack>
              </Region>

              <Divider />

              <Region title="Linked internal audits" meta={`${detail.linkedAudits.length}`}>
                {detail.linkedAudits.length === 0 ? (
                  <Text color="secondary">No internal audits linked to this review.</Text>
                ) : (
                  <List aria-label="Linked internal audits" hasDividers edge="flush">
                    {detail.linkedAudits.map((audit) => (
                      <ListItem
                        key={audit.id}
                        label={(
                          <HStack gap={2} vAlign="center" wrap="wrap">
                            <Link href={internalAuditHref(audit.id, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}>
                              {audit.title}
                            </Link>
                            <AuditStatusText status={audit.status} />
                          </HStack>
                        )}
                        description={(
                          <Text type="supporting" color="secondary" className="oc-facts-line">
                            <Fact>IA-{audit.id}</Fact>
                            <Fact>
                              {audit.auditDate
                                ? <>Held <DateText value={audit.auditDate} /></>
                                : <>Planned <DateText value={audit.plannedDate} /></>}
                            </Fact>
                          </Text>
                        )}
                      />
                    ))}
                  </List>
                )}
              </Region>

              <Divider />

              <Region title="Linked nonconformities and corrective actions" meta={`${detail.linkedNonconformities.length}`}>
                {detail.linkedNonconformities.length === 0 ? (
                  <Text color="secondary">No corrective actions linked to this review.</Text>
                ) : (
                  <List aria-label="Linked corrective actions" hasDividers edge="flush">
                    {detail.linkedNonconformities.map((nc) => (
                      <ListItem
                        key={nc.id}
                        label={(
                          <HStack gap={2} vAlign="center" wrap="wrap">
                            <Link href={nonconformityHref(nc.id, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}>
                              {nc.title}
                            </Link>
                            <NonconformityStatusText status={nc.status} />
                          </HStack>
                        )}
                        description={(
                          <Text type="supporting" color="secondary" className="oc-facts-line">
                            <Fact>NC-{nc.id}</Fact>
                            <Fact>{SEVERITY_LABELS[nc.severity]}</Fact>
                            <Fact>Due <DateText value={nc.dueOn} /></Fact>
                          </Text>
                        )}
                      />
                    ))}
                  </List>
                )}
              </Region>
            </VStack>
          )}

          {tab === "decisions" && (
            <VStack gap={6}>
              <Region title="Recorded outputs and decisions" meta={`${review.decisions.length}`}>
                <List aria-label="Mandatory management review outputs" hasDividers edge="flush">
                  {MANDATORY_REVIEW_OUTPUTS.map((output) => {
                    if (output.category === "signoff") {
                      return (
                        <ListItem
                          key={output.category}
                          label={output.title}
                          description={(
                            <Text type="supporting" color="secondary" className="oc-facts-line">
                              <Fact>Meeting date <DateText value={review.reviewDate} /></Fact>
                              <Fact>{review.attendees.length} {review.attendees.length === 1 ? "attendee" : "attendees"}</Fact>
                              <Fact>
                                {review.completedAt
                                  ? <>Completed <DateText value={review.completedAt} withTime /></>
                                  : "Draft sign-off pending"}
                              </Fact>
                            </Text>
                          )}
                        />
                      );
                    }
                    const matching = review.decisions.filter((d) => d.category === output.category);
                    return (
                      <ListItem
                        key={output.category}
                        label={output.title}
                        description={(
                          <VStack gap={1}>
                            {matching.length > 0 ? (
                              matching.map((decision, idx) => (
                                <WrittenText key={idx} as="p">{decision.summary}</WrittenText>
                              ))
                            ) : (
                              <Text color="secondary">
                                None recorded yet. {output.description}
                              </Text>
                            )}
                          </VStack>
                        )}
                      />
                    );
                  })}
                  {review.decisions
                    .filter((decision) => decision.category === "general")
                    .map((decision, idx) => (
                      <ListItem
                        key={`general-${idx}`}
                        label={DECISION_CATEGORY_LABELS.general}
                        description={<WrittenText as="p">{decision.summary}</WrittenText>}
                      />
                    ))}
                </List>
              </Region>

              <Divider />

              <ActionRegion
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
                  <List aria-label="Management review actions" hasDividers edge="flush">
                    {detail.actions.map((action) => (
                      <ListItem
                        key={action.id}
                        label={(
                          <RowWithAction
                            summary={(
                              <VStack gap={1}>
                                <HStack gap={2} vAlign="center" wrap="wrap">
                                  <Text type="label">{action.title}</Text>
                                  <ReviewActionStatusText status={action.status} />
                                </HStack>
                                <HStack gap={3} vAlign="center" wrap="wrap">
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
                                </HStack>
                                {action.description && <WrittenText as="p">{action.description}</WrittenText>}
                              </VStack>
                            )}
                            action={canMutate && action.status === "open" ? (
                              <Button
                                label="Mark completed"
                                variant="ghost"
                                size="sm"
                                isLoading={completingActionId === action.id}
                                onClick={() => void handleCompleteAction(detail, action.id)}
                              />
                            ) : undefined}
                          />
                        )}
                      />
                    ))}
                  </List>
                )}
              </ActionRegion>
            </VStack>
          )}

          {tab === "history" && (
            <ManagementReviewHistory
              key={`${review.id}:${pinned?.revision ?? ""}:${pinned?.engagementId ?? ""}`}
              access={access}
              review={review}
              pinned={pinned}
              revisionCount={detail.revisionCount}
              onAccessChange={onAccessChange}
            />
          )}
      </VStack>
    </Layout>
  );
}
