import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { buildEngagementsSearch } from "../audit-engagements/helpers";
import { evidenceHref } from "../overview-workflow/workflowState";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { PageHeader } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { NONCONFORMITY_SOURCE_LABELS, SEVERITY_LABELS } from "./constants";
import { nonconformityDetailQuery, nonconformityRevisionsQuery } from "./queries";
import {
  governanceHref,
  internalAuditHref,
  managementReviewHref,
  type NonconformityRecordTab,
} from "./route";
import { EffectivenessOutcomeText, NonconformityStatusText } from "./StatusBadges";
import type { NonconformityDetail } from "./types";

const TABS: readonly NonconformityRecordTab[] = ["details", "effectiveness", "history"];

function resolveTab(raw: string | null): NonconformityRecordTab {
  return TABS.includes(raw as NonconformityRecordTab) ? (raw as NonconformityRecordTab) : "details";
}

/** Full record page for one nonconformity and its corrective action (DESIGN.md pattern 1). */
export default function NonconformityRecord({
  access,
  nonconformityId,
  rawTab,
  operator,
  onBack,
  onTab,
  onEdit,
  onReviewEffectiveness,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  nonconformityId: string;
  rawTab: string | null;
  operator: boolean;
  onBack: () => void;
  onTab: (tab: NonconformityRecordTab) => void;
  onEdit: (detail: NonconformityDetail) => void;
  onReviewEffectiveness: (detail: NonconformityDetail) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const tab = resolveTab(rawTab);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const detailQuery = useQuery(nonconformityDetailQuery(access, nonconformityId));
  const revisionsQuery = useQuery(nonconformityRevisionsQuery(access, nonconformityId, tab === "history"));

  useEffect(() => {
    const err = detailQuery.error ?? revisionsQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [detailQuery.error, revisionsQuery.error, onAccessChange]);

  const detail = detailQuery.data;
  const nc = detail?.nonconformity;
  useRecordTitle(nc?.title);

  useEffect(() => {
    if (nc?.id) headingRef.current?.focus();
  }, [nc?.id]);

  const listHref = governanceHref({ section: "corrective-actions" });
  const crumbs = (
    <Breadcrumbs label="Corrective action navigation">
      <BreadcrumbItem
        href={listHref}
        onClick={(event) => {
          event.preventDefault();
          onBack();
        }}
      >
        Corrective actions
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{nc?.title ?? "Corrective action"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailQuery.error instanceof ApiError && detailQuery.error.status === 404) {
    return (
      <VStack gap={4}>
        {crumbs}
        <EmptyState
          headingLevel={1}
          title="Corrective action not found"
          description="It may not exist or may not be shared with you."
          actions={<Button label="Back to corrective actions" variant="secondary" onClick={onBack} />}
        />
      </VStack>
    );
  }

  if (!detail || !nc) {
    return (
      <VStack gap={4}>
        {crumbs}
        {detailQuery.isError ? (
          <Banner
            status="error"
            role="alert"
            title="Could not load corrective action"
            endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
          />
        ) : (
          <VStack gap={3} role="status" aria-busy="true" aria-label="Loading corrective action">
            <Skeleton height="var(--spacing-8)" width="45%" />
            <Skeleton height="var(--spacing-12)" width="100%" />
            <Skeleton height="var(--spacing-12)" width="100%" />
          </VStack>
        )}
      </VStack>
    );
  }

  const open = nc.status !== "closed";

  return (
    <VStack gap={5}>
      {crumbs}
      <PageHeader
        title={nc.title}
        description={`NC-${nc.id} · Revision ${nc.revision}`}
        headingRef={headingRef}
        primaryAction={operator && open ? (
          <Button
            label="Record effectiveness review"
            variant="primary"
            onClick={() => onReviewEffectiveness(detail)}
          />
        ) : undefined}
        secondaryActions={operator && open ? (
          <Button label="Edit details" variant="secondary" onClick={() => onEdit(detail)} />
        ) : undefined}
      />

      {detailQuery.isError && (
        <Banner
          status="warning"
          role="status"
          title="Corrective action could not be refreshed"
          description="Showing the last loaded revision."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
        />
      )}

      <Panel>
        <MetadataList orientation="horizontal" columns="multi">
          <MetadataListItem label="Status">
            <NonconformityStatusText status={nc.status} />
          </MetadataListItem>
          <MetadataListItem label="Owner">
            <Person person={nc.owner} inline />
          </MetadataListItem>
          <MetadataListItem label="Severity">
            <Text>{SEVERITY_LABELS[nc.severity]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Due date">
            {nc.status === "closed"
              ? <DateText value={nc.dueOn} />
              : <DueText date={nc.dueOn} state={nc.overdue ? "overdue" : "none"} />}
          </MetadataListItem>
          <MetadataListItem label="Source">
            <Text>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Text>
          </MetadataListItem>
        </MetadataList>
      </Panel>

      <TabList value={tab} onChange={(value) => onTab(value as NonconformityRecordTab)} hasDivider aria-label="Corrective action sections">
        <Tab value="details" label="Details" />
        <Tab
          value="effectiveness"
          label="Effectiveness reviews"
          endContent={<Text type="supporting">{detail.effectivenessReviews.length}</Text>}
        />
        <Tab value="history" label="History" endContent={<Text type="supporting">{detail.revisionCount}</Text>} />
      </TabList>

      {tab === "details" && (
        <VStack gap={5}>
          <Region title="Nonconformity and corrective action">
            <Panel>
              <MetadataList>
                <MetadataListItem label="Description">
                  <WrittenText as="p">{nc.description}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label="Immediate correction">
                  {nc.correction
                    ? <WrittenText as="p">{nc.correction}</WrittenText>
                    : <Text color="secondary">Not recorded yet</Text>}
                </MetadataListItem>
                <MetadataListItem label="Root cause">
                  {nc.rootCause
                    ? <WrittenText as="p">{nc.rootCause}</WrittenText>
                    : <Text color="secondary">Not recorded yet</Text>}
                </MetadataListItem>
                <MetadataListItem label="Corrective action">
                  {nc.correctiveAction
                    ? <WrittenText as="p">{nc.correctiveAction}</WrittenText>
                    : <Text color="secondary">Not recorded yet</Text>}
                </MetadataListItem>
                <MetadataListItem label="Discovered on">
                  <DateText value={nc.discoveredOn} />
                </MetadataListItem>
                {nc.dueReason && (
                  <MetadataListItem label="Due date note">
                    <WrittenText as="p">{nc.dueReason}</WrittenText>
                  </MetadataListItem>
                )}
                {nc.controlId && (
                  <MetadataListItem label="Related control">
                    <Link href={workspaceHref("controls", { control: nc.controlId })} hasUnderline>
                      {nc.controlTitle ?? `Control ${nc.controlId}`}
                    </Link>
                  </MetadataListItem>
                )}
              </MetadataList>
            </Panel>
          </Region>

          {(detail.internalAuditSource || detail.engagementSource || detail.checkSource || detail.managementReviewSource) && (
            <Region title="Linked source">
              <Panel>
                <MetadataList>
                  {detail.internalAuditSource && (
                    <MetadataListItem label="Internal audit">
                      <VStack gap={1}>
                        <Link href={internalAuditHref(detail.internalAuditSource.auditId, "findings")} hasUnderline>
                          IA-{detail.internalAuditSource.auditId} · {detail.internalAuditSource.auditTitle}
                        </Link>
                        {detail.internalAuditSource.findingTitle && (
                          <Text type="supporting" color="secondary">
                            Finding: {detail.internalAuditSource.findingTitle}
                          </Text>
                        )}
                      </VStack>
                    </MetadataListItem>
                  )}
                  {detail.engagementSource && (
                    <MetadataListItem label="Audit engagement exception">
                      <VStack gap={1}>
                        <Link
                          href={hrefForViewSearch(buildEngagementsSearch({ engagementId: detail.engagementSource.engagementId }))}
                          hasUnderline
                        >
                          {detail.engagementSource.engagementTitle}
                        </Link>
                        <Text type="supporting" color="secondary" className="oc-facts-line">
                          <Fact>{detail.engagementSource.selectionLabel}</Fact>
                          {detail.engagementSource.auditor && <Fact>{detail.engagementSource.auditor.displayName}</Fact>}
                          {detail.engagementSource.recordedAt && (
                            <Fact><DateText value={detail.engagementSource.recordedAt} withTime /></Fact>
                          )}
                        </Text>
                      </VStack>
                    </MetadataListItem>
                  )}
                  {detail.checkSource && (
                    <MetadataListItem label="Failed check">
                      <Link href={evidenceHref(detail.checkSource.checkId)} hasUnderline>
                        {detail.checkSource.title ?? detail.checkSource.checkId}
                      </Link>
                    </MetadataListItem>
                  )}
                  {detail.managementReviewSource && (
                    <MetadataListItem label="Management review">
                      <Link href={managementReviewHref(detail.managementReviewSource.reviewId)} hasUnderline>
                        MR-{detail.managementReviewSource.reviewId} · {detail.managementReviewSource.title}
                      </Link>
                    </MetadataListItem>
                  )}
                </MetadataList>
              </Panel>
            </Region>
          )}
        </VStack>
      )}

      {tab === "effectiveness" && (
        <ActionRegion
          title="Effectiveness reviews"
          meta={`${detail.effectivenessReviews.length}`}
          actions={operator && open ? (
            <Button
              label="Record effectiveness review"
              variant="secondary"
              onClick={() => onReviewEffectiveness(detail)}
            />
          ) : undefined}
        >
          {detail.effectivenessReviews.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No effectiveness review recorded"
              description={operator
                ? "A member other than the corrective action owner must verify effectiveness before closing this item."
                : "No effectiveness review has been recorded on the shared revisions."}
              actions={operator && open ? (
                <Button
                  label="Record effectiveness review"
                  variant="secondary"
                  onClick={() => onReviewEffectiveness(detail)}
                />
              ) : undefined}
            />
          ) : (
            <Panel layout="padded">
              <List aria-label="Effectiveness reviews" hasDividers edge="flush">
                {detail.effectivenessReviews.map((review) => (
                  <ListItem
                    key={review.id}
                    label={(
                      <HStack gap={2} vAlign="center" wrap="wrap">
                        <EffectivenessOutcomeText outcome={review.outcome} />
                        <Text type="supporting" color="secondary">
                          Reviewed <DateText value={review.reviewedOn} />
                        </Text>
                      </HStack>
                    )}
                    description={(
                      <VStack gap={1}>
                        <Text type="supporting" color="secondary" className="oc-facts-line">
                          <Fact>Reviewer: {review.reviewer ? personName(review.reviewer) : UNKNOWN_MEMBER_LABEL}</Fact>
                          <Fact><DateText value={review.recordedAt} withTime /></Fact>
                          <Fact>Revision {review.nonconformityRevision}</Fact>
                        </Text>
                        <WrittenText as="p">{review.notes}</WrittenText>
                      </VStack>
                    )}
                  />
                ))}
              </List>
            </Panel>
          )}
        </ActionRegion>
      )}

      {tab === "history" && (
        <Region title="Revision history" meta={`${detail.revisionCount}`}>
          {revisionsQuery.isLoading ? (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading revision history">
              {[0, 1].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : revisionsQuery.isError ? (
            <Banner
              status="error"
              role="alert"
              title="Could not load revision history"
              endContent={<Button label="Retry" variant="secondary" onClick={() => void revisionsQuery.refetch()} />}
            />
          ) : (
            <Panel layout="padded">
              <List aria-label="Corrective action revisions" hasDividers edge="flush">
                {(revisionsQuery.data?.revisions ?? [nc]).map((rev) => (
                  <ListItem
                    key={rev.revision}
                    label={(
                      <HStack gap={2} vAlign="center" wrap="wrap">
                        <Text type="label">Revision {rev.revision}</Text>
                        <NonconformityStatusText status={rev.status} />
                      </HStack>
                    )}
                    description={(
                      <Text type="supporting" color="secondary" className="oc-facts-line">
                        <Fact>{rev.revisedBy?.displayName ?? "Recorded"}</Fact>
                        <Fact><DateText value={rev.revisedAt} withTime /></Fact>
                        <Fact>Due <DateText value={rev.dueOn} /></Fact>
                      </Text>
                    )}
                  />
                ))}
              </List>
            </Panel>
          )}
        </Region>
      )}
    </VStack>
  );
}
