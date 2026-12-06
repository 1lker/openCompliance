import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent } from "@astryxdesign/core/Layout";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useRouter } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { scopeKinds } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { PageHeader } from "../ui/PageHeader";
import { Person, type PersonRecord } from "../ui/Person";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { vendorHref } from "../vendors/route";
import {
  ChangeOwnerDialog,
  ChangeReviewIntervalDialog,
  MarkReviewedDialog,
} from "./ActivityReviewDialog";
import DpiaRecordDrawer from "./DpiaRecordDrawer";
import DpiaScreeningDrawer from "./DpiaScreeningDrawer";
import ProcessingActivityFormDrawer from "./ProcessingActivityFormDrawer";
import ProcessingActivityRevisions from "./ProcessingActivityRevisions";
import {
  ActivityLifecycleText,
  ActivityReviewText,
  DpiaDecisionText,
  DpiaStatusText,
} from "./ProcessingActivityStatus";
import {
  useChangeActivityStatusMutation,
  useDpiaRecordsQuery,
  useDpiaScreeningsQuery,
  useProcessingActivityDetailQuery,
  useProcessingActivityRevisionsQuery,
} from "./queries";
import {
  buildRecordHref,
  parseRecordTab,
  registerBreadcrumbHref,
  type ProcessingActivityRecordTab,
} from "./route";
import {
  CATALOG_PAGE_SIZE,
  DPIA_SCREENING_QUESTION_KEYS,
  dpiaDecisionLabels,
  dpiaScreeningOutcomeLabels,
  dpiaScreeningQuestionLabels,
  formatReviewInterval,
  legalBasisLabels,
  processingActivityChangeLabel,
  processingActivityErrorMessage,
  processingRoleArticleLabels,
  type DpiaRecord,
  type DpiaScreening,
  type ProcessingActivity,
} from "./types";

type RecordOverlay =
  | "edit"
  | "review"
  | "owner"
  | "interval"
  | "screen"
  | "dpia"
  | "retire"
  | "reactivate"
  | null;

function matchingCurrentDpia(
  screening: DpiaScreening | null,
  latestDpia: DpiaRecord | null,
  records: readonly DpiaRecord[] = [],
): DpiaRecord | null {
  if (!screening) return null;
  if (latestDpia && latestDpia.screeningId === screening.id) return latestDpia;
  return records.find((record) => record.screeningId === screening.id) ?? null;
}

function DetailsTab({ activity, narrow }: { activity: ProcessingActivity; narrow: boolean }) {
  const labelConfig = narrow ? { position: "top" as const } : undefined;
  return (
    <VStack gap={6}>
      <Region title="Processing details">
        <MetadataList label={labelConfig}>
          <MetadataListItem label="Purpose">
            <WrittenText>{activity.purpose}</WrittenText>
          </MetadataListItem>
          <MetadataListItem label="Role">
            <Text>{processingRoleArticleLabels[activity.role]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Legal basis">
            {activity.legalBasis ? (
              <VStack gap={1}>
                <Text>{legalBasisLabels[activity.legalBasis]}</Text>
                {activity.legalBasisNotes && (
                  <WrittenText color="secondary">
                    {activity.legalBasisNotes}
                  </WrittenText>
                )}
              </VStack>
            ) : (
              <Text color="secondary">Not recorded</Text>
            )}
          </MetadataListItem>
          {(activity.role === "processor" || activity.controllerDetails) && (
            <MetadataListItem label="Controller details">
              {activity.controllerDetails ? (
                <WrittenText>{activity.controllerDetails}</WrittenText>
              ) : (
                <Text color="secondary">Not recorded</Text>
              )}
            </MetadataListItem>
          )}
          <MetadataListItem label="Categories of data subjects">
            {activity.categoriesOfDataSubjects.length > 0 ? (
              <Text>{activity.categoriesOfDataSubjects.join(", ")}</Text>
            ) : (
              <Text color="secondary">None recorded</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Categories of personal data">
            {activity.categoriesOfPersonalData.length > 0 ? (
              <Text>{activity.categoriesOfPersonalData.join(", ")}</Text>
            ) : (
              <Text color="secondary">None recorded</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Special categories of personal data">
            <Text>{activity.specialCategories ? "Yes" : "No"}</Text>
          </MetadataListItem>
          <MetadataListItem label="Large-scale processing">
            <Text>{activity.largeScale ? "Yes" : "No"}</Text>
          </MetadataListItem>
          <MetadataListItem label="Recipients">
            {activity.recipients.length > 0 ? (
              <Text>{activity.recipients.join(", ")}</Text>
            ) : (
              <Text color="secondary">None recorded</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Third-country transfers">
            {activity.thirdCountryTransfers ? (
              <WrittenText>{activity.thirdCountryTransfers}</WrittenText>
            ) : (
              <Text color="secondary">None recorded</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Transfer safeguard">
            {activity.transferSafeguard ? (
              <WrittenText>{activity.transferSafeguard}</WrittenText>
            ) : (
              <Text color="secondary">None recorded</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Retention period">
            {activity.retentionPeriod ? (
              <WrittenText>{activity.retentionPeriod}</WrittenText>
            ) : (
              <Text color="secondary">Not recorded</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Review cadence">
            <VStack gap={1}>
              <Text>{formatReviewInterval(activity.reviewIntervalDays)}</Text>
              <Text type="supporting" color="secondary">
                {activity.lastReviewedOn ? (
                  <>Last reviewed <DateText value={activity.lastReviewedOn} /></>
                ) : (
                  "Never reviewed"
                )}
              </Text>
              {activity.reviewNote && (
                <WrittenText color="secondary">{activity.reviewNote}</WrittenText>
              )}
            </VStack>
          </MetadataListItem>
          <MetadataListItem label="Current revision">
            <HStack gap={1.5} wrap="wrap" vAlign="center">
              <Text>Revision {activity.revision}</Text>
              <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
              <Person person={activity.revisedBy} inline />
              <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
              <Text type="supporting" color="secondary">
                <DateText value={activity.revisedAt} withTime />
              </Text>
            </HStack>
          </MetadataListItem>
        </MetadataList>
      </Region>

      <Divider />

      <Region title="Linked records">
        <MetadataList label={labelConfig}>
          <MetadataListItem label="Processors (vendors)">
            {activity.processors.length > 0 ? (
              <VStack as="ul" gap={1}>
                {activity.processors.map((vendor) => (
                  <li key={vendor.id}>
                    <Link href={vendorHref(vendor.id)} hasUnderline>
                      {vendor.name}
                    </Link>
                    {vendor.country && (
                      <Text as="span" type="supporting" color="secondary">
                        {" · "}{vendor.country}
                      </Text>
                    )}
                  </li>
                ))}
              </VStack>
            ) : (
              <Text color="secondary">None linked</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Security measures (controls)">
            {activity.securityMeasures.length > 0 ? (
              <VStack as="ul" gap={1}>
                {activity.securityMeasures.map((control) => (
                  <li key={control.id}>
                    <Link href={controlHref(control.id)} hasUnderline>
                      {control.title}
                    </Link>
                  </li>
                ))}
              </VStack>
            ) : (
              <Text color="secondary">None linked</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Systems (program scope)">
            {activity.systems.length > 0 ? (
              <VStack as="ul" gap={1}>
                {activity.systems.map((system) => {
                  const kindLabel = Object.hasOwn(scopeKinds, system.kind)
                    ? scopeKinds[system.kind as keyof typeof scopeKinds]
                    : system.kind;
                  return (
                    <li key={system.id}>
                      <Link href={workspaceHref("program-scope", { entry: system.id })} hasUnderline>
                        {system.name}
                      </Link>
                      {kindLabel && (
                        <Text as="span" type="supporting" color="secondary">
                          {" · "}{kindLabel}
                        </Text>
                      )}
                    </li>
                  );
                })}
              </VStack>
            ) : (
              <Text color="secondary">None linked</Text>
            )}
          </MetadataListItem>
        </MetadataList>
      </Region>
    </VStack>
  );
}

function DpiaRecordMetadata({
  record,
  labelConfig,
}: {
  record: DpiaRecord;
  labelConfig: { position: "top" } | undefined;
}) {
  return (
    <MetadataList label={labelConfig}>
      <MetadataListItem label="Decision">
        <DpiaDecisionText decision={record.decision} />
      </MetadataListItem>
      <MetadataListItem label="Approver">
        <HStack gap={1.5} wrap="wrap" vAlign="center">
          <Person person={record.approver} inline />
          <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
          <Text type="supporting" color="secondary">
            Decided <DateText value={record.decidedAt} withTime />
          </Text>
        </HStack>
      </MetadataListItem>
      <MetadataListItem label="Description">
        <WrittenText>{record.description}</WrittenText>
      </MetadataListItem>
      <MetadataListItem label="Necessity and proportionality">
        <WrittenText>{record.necessityAndProportionality}</WrittenText>
      </MetadataListItem>
      <MetadataListItem label="Linked risks">
        {record.risks.length > 0 ? (
          <VStack as="ul" gap={1}>
            {record.risks.map((risk) => (
              <li key={risk.id}>
                <Link href={workspaceHref("risk-register")} hasUnderline>
                  {risk.title}
                </Link>
              </li>
            ))}
          </VStack>
        ) : (
          <Text color="secondary">None linked</Text>
        )}
      </MetadataListItem>
      <MetadataListItem label="Measures">
        <WrittenText>{record.measures}</WrittenText>
      </MetadataListItem>
      <MetadataListItem label="DPO advice">
        {record.dpoAdvice ? (
          <WrittenText>{record.dpoAdvice}</WrittenText>
        ) : (
          <Text color="secondary">Not recorded</Text>
        )}
      </MetadataListItem>
      <MetadataListItem label="Recorded by">
        <HStack gap={1.5} wrap="wrap" vAlign="center">
          <Person person={record.recordedBy} inline />
          <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
          <Text type="supporting" color="secondary">
            <DateText value={record.recordedAt} withTime />
          </Text>
        </HStack>
      </MetadataListItem>
    </MetadataList>
  );
}

function DpiaTab({
  access,
  activity,
  latestScreening,
  latestDpia,
  narrow,
  onOpenScreening,
  onOpenDpia,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  activity: ProcessingActivity;
  latestScreening: DpiaScreening | null;
  latestDpia: DpiaRecord | null;
  narrow: boolean;
  onOpenScreening: () => void;
  onOpenDpia: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const labelConfig = narrow ? { position: "top" as const } : undefined;
  const screeningsQuery = useDpiaScreeningsQuery(access, activity.id, onAccessChange);
  const dpiaQuery = useDpiaRecordsQuery(access, activity.id, onAccessChange);

  const currentScreening = latestScreening ?? screeningsQuery.screenings[0] ?? null;
  const currentDpia = matchingCurrentDpia(currentScreening, latestDpia, dpiaQuery.records);
  const supersededDpias = useMemo(() => {
    const items = dpiaQuery.records.filter(
      (record) => !currentScreening || record.screeningId !== currentScreening.id,
    );
    if (
      latestDpia
      && (!currentScreening || latestDpia.screeningId !== currentScreening.id)
      && !items.some((record) => record.id === latestDpia.id)
    ) {
      return [latestDpia, ...items];
    }
    return items;
  }, [currentScreening, dpiaQuery.records, latestDpia]);

  const triggeredCriteria = currentScreening
    ? DPIA_SCREENING_QUESTION_KEYS.filter((key) => currentScreening.answers[key])
    : [];
  const canRecordDpia =
    activity.status === "active"
    && (activity.dpiaStatus === "required" || activity.dpiaStatus === "completed" || currentScreening?.outcome === "required");

  return (
    <VStack gap={6}>
      <ActionRegion
        title="DPIA screening"
        meta={currentScreening ? `Revision ${currentScreening.activityRevision}` : undefined}
        actions={activity.status === "active" ? (
          <Button
            label={currentScreening ? "Update screening" : "Screen for DPIA"}
            variant="secondary"
            onClick={onOpenScreening}
          />
        ) : undefined}
      >
        {activity.dpiaScreeningStale && (
          <Banner
            status="warning"
            collapsible={false}
            title="DPIA screening needs re-evaluation"
            description="High-risk flags on this activity changed after the latest screening. Update screening to confirm whether a DPIA is needed."
          />
        )}

        {currentScreening ? (
          <VStack gap={4}>
            <MetadataList label={labelConfig}>
              <MetadataListItem label="Outcome">
                <DpiaStatusText
                  status={currentScreening.outcome}
                  stale={activity.dpiaScreeningStale}
                />
              </MetadataListItem>
              <MetadataListItem label="Screened">
                <HStack gap={1.5} wrap="wrap" vAlign="center">
                  <Person person={currentScreening.screenedBy} inline />
                  <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
                  <Text type="supporting" color="secondary">
                    <DateText value={currentScreening.screenedAt} withTime />
                  </Text>
                </HStack>
              </MetadataListItem>
              <MetadataListItem label="Triggered criteria">
                {triggeredCriteria.length > 0 ? (
                  <VStack as="ul" gap={1}>
                    {triggeredCriteria.map((key) => (
                      <li key={key}>
                        <Text>{dpiaScreeningQuestionLabels[key]}</Text>
                      </li>
                    ))}
                  </VStack>
                ) : (
                  <Text color="secondary">None of the nine Article 35 criteria selected</Text>
                )}
              </MetadataListItem>
              {currentScreening.reason && (
                <MetadataListItem label="Reason">
                  <WrittenText>{currentScreening.reason}</WrittenText>
                </MetadataListItem>
              )}
              {currentScreening.approver && (
                <MetadataListItem label="Approver">
                  <Person person={currentScreening.approver} />
                </MetadataListItem>
              )}
            </MetadataList>

            <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show all 9 screening answers</Text>}>
              <MetadataList label={labelConfig}>
                {DPIA_SCREENING_QUESTION_KEYS.map((key) => (
                  <MetadataListItem key={key} label={dpiaScreeningQuestionLabels[key]}>
                    <Text>{currentScreening.answers[key] ? "Yes" : "No"}</Text>
                  </MetadataListItem>
                ))}
              </MetadataList>
            </Collapsible>
          </VStack>
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title="Not screened yet"
            description="Screen this activity against GDPR Article 35 criteria to decide whether a DPIA is needed."
          />
        )}
      </ActionRegion>

      <Divider />

      <ActionRegion
        title="Data protection impact assessment"
        meta={currentDpia ? `Version ${currentDpia.version}` : undefined}
        actions={canRecordDpia ? (
          <Button
            label={currentDpia ? "Update DPIA" : "Record DPIA"}
            variant="secondary"
            onClick={onOpenDpia}
          />
        ) : undefined}
      >
        <VStack gap={4}>
          {currentDpia ? (
            <DpiaRecordMetadata record={currentDpia} labelConfig={labelConfig} />
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title={activity.dpiaStatus === "required" ? "DPIA required" : "No DPIA recorded"}
              description={
                activity.dpiaStatus === "required"
                  ? "Record the impact assessment, linked risks, mitigating measures, DPO advice and approval decision."
                  : activity.dpiaStatus === "not_required"
                    ? "DPIA screening recorded that no impact assessment is needed for this activity."
                    : "Complete DPIA screening first to decide whether a DPIA is needed."
              }
            />
          )}

          {supersededDpias.length > 0 && (
            <VStack gap={3}>
              <Divider />
              <Text color="secondary">
                {supersededDpias.length === 1
                  ? "An earlier DPIA from a prior screening was superseded when this activity was re-screened."
                  : `${supersededDpias.length} earlier DPIAs from prior screenings were superseded when this activity was re-screened.`}
              </Text>
              {supersededDpias.map((record) => (
                <Collapsible
                  key={record.id}
                  defaultIsOpen={false}
                  trigger={<Text as="span">Show superseded DPIA (Version {record.version})</Text>}
                >
                  <DpiaRecordMetadata record={record} labelConfig={labelConfig} />
                </Collapsible>
              ))}
            </VStack>
          )}
        </VStack>
      </ActionRegion>
    </VStack>
  );
}

type ActivityStreamKind = "revisions" | "screenings" | "dpias";

interface ActivityTimelineEvent {
  id: string;
  stream: ActivityStreamKind;
  at: string;
  atMs: number;
  title: string;
  actor: PersonRecord;
  detail?: string;
}

function streamWatermark(
  events: readonly ActivityTimelineEvent[],
  hasMore: boolean,
  isError: boolean,
): number {
  if (!hasMore || isError) return Number.NEGATIVE_INFINITY;
  let oldest = Number.POSITIVE_INFINITY;
  for (const event of events) {
    if (event.atMs < oldest) oldest = event.atMs;
  }
  return oldest;
}

function ActivityTab({
  access,
  activityId,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  activityId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [page, setPage] = useState(1);
  useEffect(() => {
    setPage(1);
  }, [activityId]);

  const revisionsQuery = useProcessingActivityRevisionsQuery(access, activityId, onAccessChange);
  const screeningsQuery = useDpiaScreeningsQuery(access, activityId, onAccessChange);
  const dpiaQuery = useDpiaRecordsQuery(access, activityId, onAccessChange);

  const queriesRef = useRef({ revisionsQuery, screeningsQuery, dpiaQuery });
  queriesRef.current = { revisionsQuery, screeningsQuery, dpiaQuery };

  const initialLoading =
    revisionsQuery.isLoading || screeningsQuery.isLoading || dpiaQuery.isLoading;
  const failed = revisionsQuery.isError || screeningsQuery.isError || dpiaQuery.isError;

  const revisionEvents = useMemo<ActivityTimelineEvent[]>(
    () =>
      revisionsQuery.revisions.map((rev) => ({
        id: `rev-${rev.revision}`,
        stream: "revisions",
        at: rev.revisedAt,
        atMs: Date.parse(rev.revisedAt),
        title: `Revision ${rev.revision} · ${processingActivityChangeLabel(rev.change)}`,
        actor: rev.revisedBy,
        detail: rev.reviewNote ?? undefined,
      })),
    [revisionsQuery.revisions],
  );
  const screeningEvents = useMemo<ActivityTimelineEvent[]>(
    () =>
      screeningsQuery.screenings.map((screening) => ({
        id: `screening-${screening.id}`,
        stream: "screenings",
        at: screening.screenedAt,
        atMs: Date.parse(screening.screenedAt),
        title: `DPIA screening · ${dpiaScreeningOutcomeLabels[screening.outcome]}`,
        actor: screening.screenedBy,
        detail: screening.reason ?? undefined,
      })),
    [screeningsQuery.screenings],
  );
  const dpiaEvents = useMemo<ActivityTimelineEvent[]>(
    () =>
      dpiaQuery.records.map((record) => ({
        id: `dpia-${record.id}`,
        stream: "dpias",
        at: record.recordedAt,
        atMs: Date.parse(record.recordedAt),
        title: `DPIA version ${record.version} · ${dpiaDecisionLabels[record.decision]}`,
        actor: record.recordedBy,
      })),
    [dpiaQuery.records],
  );

  const watermarks = useMemo(
    () => ({
      revisions: streamWatermark(revisionEvents, revisionsQuery.hasMore, revisionsQuery.isError),
      screenings: streamWatermark(screeningEvents, screeningsQuery.hasMore, screeningsQuery.isError),
      dpias: streamWatermark(dpiaEvents, dpiaQuery.hasMore, dpiaQuery.isError),
    }),
    [
      dpiaEvents,
      dpiaQuery.hasMore,
      dpiaQuery.isError,
      revisionEvents,
      revisionsQuery.hasMore,
      revisionsQuery.isError,
      screeningEvents,
      screeningsQuery.hasMore,
      screeningsQuery.isError,
    ],
  );

  const events = useMemo<ActivityTimelineEvent[]>(
    () =>
      [...revisionEvents, ...screeningEvents, ...dpiaEvents].sort(
        (left, right) => right.atMs - left.atMs || left.id.localeCompare(right.id),
      ),
    [dpiaEvents, revisionEvents, screeningEvents],
  );

  const confirmedCount = useMemo(() => {
    let count = 0;
    for (const event of events) {
      const otherWatermark = Math.max(
        event.stream === "revisions" ? Number.NEGATIVE_INFINITY : watermarks.revisions,
        event.stream === "screenings" ? Number.NEGATIVE_INFINITY : watermarks.screenings,
        event.stream === "dpias" ? Number.NEGATIVE_INFINITY : watermarks.dpias,
      );
      if (event.atMs > otherWatermark) count += 1;
    }
    return count;
  }, [events, watermarks]);

  const needed = page * CATALOG_PAGE_SIZE;
  const nextStreamToLoad = useMemo<ActivityStreamKind | null>(() => {
    if (initialLoading || confirmedCount >= needed) return null;
    const candidates: Array<{
      stream: ActivityStreamKind;
      watermark: number;
      fetching: boolean;
    }> = [];
    if (revisionsQuery.hasMore && !revisionsQuery.isError) {
      candidates.push({
        stream: "revisions",
        watermark: watermarks.revisions,
        fetching: revisionsQuery.isFetchingNextPage,
      });
    }
    if (screeningsQuery.hasMore && !screeningsQuery.isError) {
      candidates.push({
        stream: "screenings",
        watermark: watermarks.screenings,
        fetching: screeningsQuery.isFetchingNextPage,
      });
    }
    if (dpiaQuery.hasMore && !dpiaQuery.isError) {
      candidates.push({
        stream: "dpias",
        watermark: watermarks.dpias,
        fetching: dpiaQuery.isFetchingNextPage,
      });
    }
    if (candidates.length === 0) return null;
    candidates.sort((left, right) => right.watermark - left.watermark);
    const top = candidates[0]!;
    return top.fetching ? null : top.stream;
  }, [
    confirmedCount,
    dpiaQuery.hasMore,
    dpiaQuery.isError,
    dpiaQuery.isFetchingNextPage,
    initialLoading,
    needed,
    revisionsQuery.hasMore,
    revisionsQuery.isError,
    revisionsQuery.isFetchingNextPage,
    screeningsQuery.hasMore,
    screeningsQuery.isError,
    screeningsQuery.isFetchingNextPage,
    watermarks,
  ]);

  useEffect(() => {
    if (nextStreamToLoad === "revisions") queriesRef.current.revisionsQuery.loadMore();
    else if (nextStreamToLoad === "screenings") queriesRef.current.screeningsQuery.loadMore();
    else if (nextStreamToLoad === "dpias") queriesRef.current.dpiaQuery.loadMore();
  }, [nextStreamToLoad]);

  const loadingMore =
    revisionsQuery.isFetchingNextPage
    || screeningsQuery.isFetchingNextPage
    || dpiaQuery.isFetchingNextPage
    || nextStreamToLoad !== null;

  const pageStart = (page - 1) * CATALOG_PAGE_SIZE;
  const pageEvents = events.slice(pageStart, pageStart + CATALOG_PAGE_SIZE);
  const anyStreamHasMore =
    revisionsQuery.hasMore || screeningsQuery.hasMore || dpiaQuery.hasMore;
  const hasMore = events.length > pageStart + CATALOG_PAGE_SIZE || anyStreamHasMore;
  const showPagination = page > 1 || hasMore;

  if (initialLoading && events.length === 0) {
    return (
      <VStack gap={3} role="status" aria-busy="true" aria-label="Loading activity">
        {[0, 1, 2].map((index) => (
          <Skeleton key={index} width="100%" height="var(--spacing-10)" />
        ))}
      </VStack>
    );
  }

  return (
    <Region title="Activity">
      <VStack gap={3}>
        {failed && (
          <Banner
            status="error"
            role="alert"
            collapsible={false}
            title="Some activity events could not be loaded."
            endContent={(
              <Button
                label="Retry"
                variant="secondary"
                onClick={() => {
                  if (revisionsQuery.isError) revisionsQuery.refetch();
                  if (screeningsQuery.isError) screeningsQuery.refetch();
                  if (dpiaQuery.isError) dpiaQuery.refetch();
                }}
              />
            )}
          />
        )}
        {pageEvents.length === 0 && loadingMore ? (
          <VStack gap={3} role="status" aria-busy="true" aria-label="Loading older activity">
            {[0, 1, 2].map((index) => (
              <Skeleton key={index} width="100%" height="var(--spacing-10)" />
            ))}
          </VStack>
        ) : pageEvents.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={page === 1 ? "No activity recorded yet" : "No older activity on this page"}
            description={
              page === 1
                ? "Revisions, reviews and DPIA events for this processing activity appear here."
                : "Return to the previous page to see newer events."
            }
          />
        ) : (
          <List aria-label="Processing activity events" hasDividers edge="flush">
            {pageEvents.map((event) => (
              <ListItem
                key={event.id}
                label={<Text weight="semibold">{event.title}</Text>}
                description={(
                  <VStack gap={1}>
                    <HStack gap={1.5} wrap="wrap" vAlign="center">
                      <Person person={event.actor} inline />
                      <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
                      <Text type="supporting" color="secondary">
                        <DateText value={event.at} withTime />
                      </Text>
                    </HStack>
                    {event.detail && <WrittenText>{event.detail}</WrittenText>}
                  </VStack>
                )}
              />
            ))}
          </List>
        )}

        {showPagination && (
          <Pagination
            variant="none"
            label="Activity pages"
            page={page}
            hasMore={hasMore}
            isDisabled={loadingMore}
            onChange={setPage}
          />
        )}
      </VStack>
    </Region>
  );
}

/**
 * Pattern 1 heavy record page for `/processing-activities/$activityId`.
 * Top-to-bottom reading order (DESIGN-GATE Check 1):
 * Breadcrumbs -> PageHeader -> Divider -> unframed multi-column MetadataList facts strip -> TabList -> sections.
 */
export default function ProcessingActivityRecordPage({
  access,
  activityId,
  search,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  activityId: string;
  search: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const router = useRouter();
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const headingRef = useRef<HTMLHeadingElement>(null);

  const activeTab = parseRecordTab(search);
  const fromParam = new URLSearchParams(search).get("from") ?? undefined;
  const backHref = registerBreadcrumbHref(search);

  const [overlay, setOverlay] = useState<RecordOverlay>(null);
  const [statusError, setStatusError] = useState("");

  const { detail, notFound, isLoading, isError, refetch } = useProcessingActivityDetailQuery(
    access,
    activityId,
    onAccessChange,
  );
  const statusMutation = useChangeActivityStatusMutation(access, onAccessChange);

  const activity = detail?.activity;
  useRecordTitle(activity?.name);

  useEffect(() => {
    if (activity?.id) headingRef.current?.focus();
  }, [activity?.id]);

  function setTab(nextTab: ProcessingActivityRecordTab) {
    const href = buildRecordHref(activityId, { tab: nextTab, from: fromParam });
    void router.navigate({ href, replace: true });
  }

  async function confirmStatusChange(target: ProcessingActivity, nextStatus: "active" | "retired") {
    setStatusError("");
    try {
      await statusMutation.mutateAsync({
        activityId: target.id,
        input: { expectedRevision: target.revision, status: nextStatus },
        requestId: crypto.randomUUID(),
      });
      setOverlay(null);
      toast.done(nextStatus === "retired" ? "Processing activity retired." : "Processing activity reactivated.");
    } catch (failure) {
      setStatusError(
        processingActivityErrorMessage(
          failure,
          nextStatus === "retired"
            ? "Could not retire the processing activity. Try again."
            : "Could not reactivate the processing activity. Try again.",
        ),
      );
    }
  }

  const breadcrumbs = (
    <Breadcrumbs label="Processing activities navigation">
      <BreadcrumbItem href={backHref}>Processing activities</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{activity?.name ?? "Processing activity"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (notFound) {
    return (
      <Layout height="auto" contentWidth={960} padding={0}>
        <LayoutContent isScrollable={false}>
          <VStack gap={4}>
            {breadcrumbs}
            <EmptyState
              headingLevel={1}
              title="Processing activity not found"
              description="It may not exist in this workspace, or you may not have access to it."
              actions={<Link href={backHref}>Back to processing activities</Link>}
            />
          </VStack>
        </LayoutContent>
      </Layout>
    );
  }

  if (!activity) {
    return (
      <Layout height="auto" contentWidth={960} padding={0}>
        <LayoutContent isScrollable={false}>
          <VStack gap={4}>
            {breadcrumbs}
            {isLoading ? (
              <VStack gap={4} role="status" aria-busy="true" aria-label="Loading processing activity">
                <Skeleton width="45%" height="var(--spacing-8)" />
                <Skeleton width="100%" height="var(--spacing-12)" />
                <Skeleton width="100%" height="var(--spacing-12)" />
              </VStack>
            ) : (
              <Banner
                status="error"
                role="alert"
                collapsible={false}
                title="The processing activity could not be loaded."
                endContent={<Button label="Retry" variant="secondary" onClick={refetch} />}
              />
            )}
          </VStack>
        </LayoutContent>
      </Layout>
    );
  }

  const currentDpiaForDrawer = matchingCurrentDpia(detail.latestScreening, detail.latestDpia);

  const menuItems: MoreMenuProps["items"] =
    activity.status === "active"
      ? [
          { label: "Mark reviewed", onClick: () => setOverlay("review") },
          { label: "Change owner", onClick: () => setOverlay("owner") },
          { label: "Change review interval", onClick: () => setOverlay("interval") },
          { label: "Screen for DPIA", onClick: () => setOverlay("screen") },
          ...(activity.dpiaStatus === "required" || activity.dpiaStatus === "completed"
            ? [{
                label: activity.dpiaStatus === "completed" ? "Update DPIA" : "Record DPIA",
                onClick: () => setOverlay("dpia"),
              }]
            : []),
          { type: "divider" as const },
          {
            label: "Retire activity",
            variant: "destructive" as const,
            onClick: () => { setStatusError(""); setOverlay("retire"); },
          },
        ]
      : [
          {
            label: "Reactivate activity",
            onClick: () => { setStatusError(""); setOverlay("reactivate"); },
          },
        ];

  return (
    <Layout height="auto" contentWidth={960} padding={0}>
      <LayoutContent isScrollable={false}>
        <VStack gap={5}>
          {breadcrumbs}

          <PageHeader
            title={activity.name}
            description={activity.purpose}
            headingRef={headingRef}
            primaryAction={
              activity.status === "active" ? (
                <Button label="Edit activity" variant="primary" onClick={() => setOverlay("edit")} />
              ) : undefined
            }
            secondaryActions={
              <MoreMenu label={`More actions for ${activity.name}`} alignment="end" items={menuItems} />
            }
          />

          {isError && (
            <Banner
              status="error"
              role="alert"
              collapsible={false}
              title="The processing activity could not be refreshed."
              description="Showing the last loaded record."
              endContent={<Button label="Retry" variant="secondary" onClick={refetch} />}
            />
          )}

          <Divider />

          <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }}>
            <MetadataListItem label="Status">
              <ActivityLifecycleText status={activity.status} />
            </MetadataListItem>
            <MetadataListItem label="Role">
              <Text>{processingRoleArticleLabels[activity.role]}</Text>
            </MetadataListItem>
            <MetadataListItem label="Owner">
              <Person person={activity.ownerActive ? activity.owner : null} />
            </MetadataListItem>
            <MetadataListItem label="DPIA">
              <DpiaStatusText status={activity.dpiaStatus} stale={activity.dpiaScreeningStale} />
            </MetadataListItem>
            <MetadataListItem label="Next review">
              <ActivityReviewText activity={activity} />
            </MetadataListItem>
          </MetadataList>

          <TabList
            role="tablist"
            value={activeTab}
            onChange={(value) => setTab(value as ProcessingActivityRecordTab)}
            hasDivider
            aria-label="Processing activity sections"
          >
            <Tab
              id="processing-activity-tab-details"
              value="details"
              label="Details"
              panelId="processing-activity-panel-details"
            />
            <Tab
              id="processing-activity-tab-dpia"
              value="dpia"
              label="DPIA"
              panelId="processing-activity-panel-dpia"
            />
            <Tab
              id="processing-activity-tab-revisions"
              value="revisions"
              label="Revisions"
              panelId="processing-activity-panel-revisions"
              endContent={<Text type="supporting" hasTabularNumbers>{activity.revision}</Text>}
            />
            <Tab
              id="processing-activity-tab-activity"
              value="activity"
              label="Activity"
              panelId="processing-activity-panel-activity"
            />
          </TabList>

          <div
            id={`processing-activity-panel-${activeTab}`}
            role="tabpanel"
            aria-labelledby={`processing-activity-tab-${activeTab}`}
          >
            {activeTab === "details" && <DetailsTab activity={activity} narrow={narrow} />}
            {activeTab === "dpia" && (
              <DpiaTab
                access={access}
                activity={activity}
                latestScreening={detail.latestScreening}
                latestDpia={detail.latestDpia}
                narrow={narrow}
                onOpenScreening={() => setOverlay("screen")}
                onOpenDpia={() => setOverlay("dpia")}
                onAccessChange={onAccessChange}
              />
            )}
            {activeTab === "revisions" && (
              <Region title="Revision history">
                <ProcessingActivityRevisions
                  access={access}
                  activityId={activity.id}
                  onAccessChange={onAccessChange}
                />
              </Region>
            )}
            {activeTab === "activity" && (
              <ActivityTab access={access} activityId={activity.id} onAccessChange={onAccessChange} />
            )}
          </div>

          {overlay === "edit" && (
            <ProcessingActivityFormDrawer
              access={access}
              activity={activity}
              onClose={() => setOverlay(null)}
              onSaved={() => setOverlay(null)}
              onAccessChange={onAccessChange}
            />
          )}

          {overlay === "screen" && (
            <DpiaScreeningDrawer
              access={access}
              activity={activity}
              latestScreening={detail.latestScreening}
              onClose={() => setOverlay(null)}
              onSaved={() => setOverlay(null)}
              onAccessChange={onAccessChange}
            />
          )}

          {overlay === "dpia" && (
            <DpiaRecordDrawer
              access={access}
              activity={activity}
              latestDpia={currentDpiaForDrawer}
              onClose={() => setOverlay(null)}
              onSaved={() => setOverlay(null)}
              onAccessChange={onAccessChange}
            />
          )}

          {overlay === "review" && (
            <MarkReviewedDialog
              access={access}
              activity={activity}
              onClose={() => setOverlay(null)}
              onSaved={() => setOverlay(null)}
              onAccessChange={onAccessChange}
            />
          )}

          {overlay === "owner" && (
            <ChangeOwnerDialog
              access={access}
              activity={activity}
              onClose={() => setOverlay(null)}
              onSaved={() => setOverlay(null)}
              onAccessChange={onAccessChange}
            />
          )}

          {overlay === "interval" && (
            <ChangeReviewIntervalDialog
              access={access}
              activity={activity}
              onClose={() => setOverlay(null)}
              onSaved={() => setOverlay(null)}
              onAccessChange={onAccessChange}
            />
          )}

          {overlay === "retire" && (
            <AlertDialog
              isOpen
              onOpenChange={(open) => { if (!open && !statusMutation.isPending) setOverlay(null); }}
              title={`Retire ${activity.name}?`}
              description={statusError || "The activity moves to Retired status. All earlier revisions and DPIA history stay readable and included in historical as-of exports."}
              actionLabel="Retire activity"
              cancelLabel="Cancel"
              actionVariant="destructive"
              isActionLoading={statusMutation.isPending}
              onAction={() => void confirmStatusChange(activity, "retired")}
            />
          )}

          {overlay === "reactivate" && (
            <AlertDialog
              isOpen
              onOpenChange={(open) => { if (!open && !statusMutation.isPending) setOverlay(null); }}
              title={`Reactivate ${activity.name}?`}
              description={statusError || "The activity returns to Active status and is included in current Article 30 exports."}
              actionLabel="Reactivate activity"
              cancelLabel="Cancel"
              isActionLoading={statusMutation.isPending}
              onAction={() => void confirmStatusChange(activity, "active")}
            />
          )}
        </VStack>
      </LayoutContent>
    </Layout>
  );
}
