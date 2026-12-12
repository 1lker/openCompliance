import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useRouter } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { controlRecordHref } from "../controls/links";
import { scopeHref } from "../program-scope/route";
import { scopeKinds } from "../program-scope/transport";
import { riskRecordHref } from "../risk-register/route";
import { createRequestId } from "../shared/requestId";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  Region,
  Rows,
  TabPanel,
  TightStack,
} from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, type PersonRecord } from "../ui/Person";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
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
import ProcessingActivityLinkedPeek, { type LinkedRecordPeekTarget } from "./ProcessingActivityLinkedPeek";
import ProcessingActivityRevisions from "./ProcessingActivityRevisions";
import {
  ActivityLifecycleText,
  ActivityReviewText,
  DpiaDecisionText,
  DpiaScreeningOutcomeText,
  DpiaStatusText,
  MissingLegalBasisText,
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
  effectiveDpiaStatus,
  formatReviewInterval,
  isApprovedDpiaDecision,
  legalBasisLabels,
  matchingCurrentDpia,
  processingActivityChangeLabel,
  processingActivityErrorMessage,
  processingRoleLabels,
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

type LinkedPeekOpener = (event: MouseEvent, target: LinkedRecordPeekTarget) => void;

function DetailsTab({
  activity,
  useHeavyPeek,
  activeLinkedPeek,
  onOpenLinked,
}: {
  activity: ProcessingActivity;
  useHeavyPeek: boolean;
  activeLinkedPeek: LinkedRecordPeekTarget | null;
  onOpenLinked: LinkedPeekOpener;
}) {
  const hasProseDetails = Boolean(
    activity.controllerDetails
    || activity.legalBasisNotes
    || activity.categoriesOfDataSubjects.length > 0
    || activity.categoriesOfPersonalData.length > 0
    || activity.recipients.length > 0
    || activity.thirdCountryTransfers
    || activity.transferSafeguard
    || activity.reviewNote,
  );
  const hasLinkedRecords =
    activity.processors.length > 0
    || activity.securityMeasures.length > 0
    || activity.systems.length > 0;

  return (
    <>
      <Region title="Processing details">
        <ContentStack>
          <Facts placement="pane">
            {(activity.legalBasis || activity.role === "controller") && (
              <MetadataListItem label="Legal basis">
                {activity.legalBasis
                  ? <Text>{legalBasisLabels[activity.legalBasis]}</Text>
                  : <MissingLegalBasisText />}
              </MetadataListItem>
            )}
            <MetadataListItem label="Sensitive personal data">
              <Text>{activity.specialCategories ? "Yes" : "No"}</Text>
            </MetadataListItem>
            <MetadataListItem label="Large-scale processing">
              <Text>{activity.largeScale ? "Yes" : "No"}</Text>
            </MetadataListItem>
            {activity.retentionPeriod && (
              <MetadataListItem label="Retention period">
                <WrittenText>{activity.retentionPeriod}</WrittenText>
              </MetadataListItem>
            )}
            <MetadataListItem label="Review cadence">
              <ItemLines>
                <Text>{formatReviewInterval(activity.reviewIntervalDays)}</Text>
                {activity.lastReviewedOn && (
                  <Text type="supporting" color="secondary">
                    Last reviewed <DateText value={activity.lastReviewedOn} />
                  </Text>
                )}
              </ItemLines>
            </MetadataListItem>
            <MetadataListItem label="Current revision">
              <ItemLines>
                <InlineRow>
                  <Text>Revision {activity.revision}</Text>
                  <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
                  <Person person={activity.revisedBy} inline />
                </InlineRow>
                <Text type="supporting" color="secondary">
                  <DateText value={activity.revisedAt} withTime />
                </Text>
              </ItemLines>
            </MetadataListItem>
          </Facts>

          {hasProseDetails && (
            <Facts placement="stack">
              {activity.controllerDetails && (
                <MetadataListItem label="Controller details">
                  <WrittenText>{activity.controllerDetails}</WrittenText>
                </MetadataListItem>
              )}
              {activity.legalBasisNotes && (
                <MetadataListItem label="Legal basis notes">
                  <WrittenText color="secondary">{activity.legalBasisNotes}</WrittenText>
                </MetadataListItem>
              )}
              {activity.categoriesOfDataSubjects.length > 0 && (
                <MetadataListItem label="Categories of data subjects">
                  <Text>{activity.categoriesOfDataSubjects.join(", ")}</Text>
                </MetadataListItem>
              )}
              {activity.categoriesOfPersonalData.length > 0 && (
                <MetadataListItem label="Categories of personal data">
                  <Text>{activity.categoriesOfPersonalData.join(", ")}</Text>
                </MetadataListItem>
              )}
              {activity.recipients.length > 0 && (
                <MetadataListItem label="Recipients">
                  <Text>{activity.recipients.join(", ")}</Text>
                </MetadataListItem>
              )}
              {activity.thirdCountryTransfers && (
                <MetadataListItem label="Transfers outside the EU/EEA">
                  <WrittenText>{activity.thirdCountryTransfers}</WrittenText>
                </MetadataListItem>
              )}
              {activity.transferSafeguard && (
                <MetadataListItem label="Transfer safeguard">
                  <WrittenText>{activity.transferSafeguard}</WrittenText>
                </MetadataListItem>
              )}
              {activity.reviewNote && (
                <MetadataListItem label="Latest review note">
                  <WrittenText color="secondary">{activity.reviewNote}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          )}
        </ContentStack>
      </Region>

      {hasLinkedRecords && (
        <Region title="Linked records">
          <Facts placement="pane">
            {activity.processors.length > 0 && (
              <MetadataListItem label="Processors (vendors)">
                <TightStack>
                  {activity.processors.map((vendor) => (
                    <InlineRow key={vendor.id}>
                      <OriginScope origin={activity.name}>
                        <Link
                          href={vendorHref(vendor.id)}
                          hasUnderline
                          aria-current={
                            useHeavyPeek && activeLinkedPeek?.kind === "vendor" && activeLinkedPeek.id === vendor.id
                              ? "true"
                              : undefined
                          }
                          onClick={useHeavyPeek
                            ? (event) => onOpenLinked(event, { kind: "vendor", id: vendor.id, title: vendor.name })
                            : undefined}
                        >
                          {vendor.name}
                        </Link>
                      </OriginScope>
                      {vendor.country && (
                        <>
                          <Text as="span" type="supporting" color="secondary" aria-hidden="true">·</Text>
                          <Text as="span" type="supporting" color="secondary">
                            {vendor.country}
                          </Text>
                        </>
                      )}
                    </InlineRow>
                  ))}
                </TightStack>
              </MetadataListItem>
            )}
            {activity.securityMeasures.length > 0 && (
              <MetadataListItem label="Security measures (controls)">
                <TightStack>
                  {activity.securityMeasures.map((control) => (
                    <OriginScope key={control.id} origin={activity.name}>
                      <Link
                        href={controlRecordHref(control.id)}
                        hasUnderline
                        aria-current={
                          useHeavyPeek && activeLinkedPeek?.kind === "control" && activeLinkedPeek.id === control.id
                            ? "true"
                            : undefined
                        }
                        onClick={useHeavyPeek
                          ? (event) => onOpenLinked(event, { kind: "control", id: control.id, title: control.title })
                          : undefined}
                      >
                        {control.title}
                      </Link>
                    </OriginScope>
                  ))}
                </TightStack>
              </MetadataListItem>
            )}
            {activity.systems.length > 0 && (
              <MetadataListItem label="Systems (program scope)">
                <TightStack>
                  {activity.systems.map((system) => {
                    const kindLabel = Object.hasOwn(scopeKinds, system.kind)
                      ? scopeKinds[system.kind as keyof typeof scopeKinds]
                      : system.kind;
                    return (
                      <InlineRow key={system.id}>
                        <OriginScope origin={activity.name}>
                          <Link
                            href={scopeHref({ filter: "active", entryId: system.id })}
                            hasUnderline
                            aria-current={
                              activeLinkedPeek?.kind === "scope" && activeLinkedPeek.id === system.id
                                ? "true"
                                : undefined
                            }
                            onClick={(event) => onOpenLinked(event, { kind: "scope", id: system.id, title: system.name })}
                          >
                            {system.name}
                          </Link>
                        </OriginScope>
                        {kindLabel && (
                          <>
                            <Text as="span" type="supporting" color="secondary" aria-hidden="true">·</Text>
                            <Text as="span" type="supporting" color="secondary">
                              {kindLabel}
                            </Text>
                          </>
                        )}
                      </InlineRow>
                    );
                  })}
                </TightStack>
              </MetadataListItem>
            )}
          </Facts>
        </Region>
      )}
    </>
  );
}

function DpiaRecordMetadata({
  record,
  originLabel,
  useHeavyPeek,
  activeLinkedPeek,
  onOpenLinked,
}: {
  record: DpiaRecord;
  originLabel: string;
  useHeavyPeek: boolean;
  activeLinkedPeek: LinkedRecordPeekTarget | null;
  onOpenLinked: LinkedPeekOpener;
}) {
  return (
    <ContentStack>
      <Facts placement="page">
        <MetadataListItem label="Decision">
          <DpiaDecisionText decision={record.decision} />
        </MetadataListItem>
        <MetadataListItem label="Approver">
          <Person
            person={record.approver}
            inline
            secondary={[
              record.singleOperator ? NO_INDEPENDENT_APPROVER : null,
              <>Decided <DateText value={record.decidedAt} withTime /></>,
            ]}
          />
        </MetadataListItem>
        <MetadataListItem label="Recorded by">
          <Person
            person={record.recordedBy}
            inline
            secondary={<DateText value={record.recordedAt} withTime />}
          />
        </MetadataListItem>
      </Facts>
      <Facts placement="stack">
        <MetadataListItem label="Description">
          <WrittenText>{record.description}</WrittenText>
        </MetadataListItem>
        <MetadataListItem label="Necessity and proportionality">
          <WrittenText>{record.necessityAndProportionality}</WrittenText>
        </MetadataListItem>
        {record.risks.length > 0 && (
          <MetadataListItem label="Linked risks">
            <TightStack>
              {record.risks.map((risk) => (
                <OriginScope key={risk.id} origin={originLabel}>
                  <Link
                    href={riskRecordHref(risk.id)}
                    hasUnderline
                    aria-current={
                      useHeavyPeek && activeLinkedPeek?.kind === "risk" && activeLinkedPeek.id === risk.id
                        ? "true"
                        : undefined
                    }
                    onClick={useHeavyPeek
                      ? (event) => onOpenLinked(event, { kind: "risk", id: risk.id, title: risk.title })
                      : undefined}
                  >
                    {risk.title}
                  </Link>
                </OriginScope>
              ))}
            </TightStack>
          </MetadataListItem>
        )}
        <MetadataListItem label="Measures">
          <WrittenText>{record.measures}</WrittenText>
        </MetadataListItem>
        {record.dpoAdvice && (
          <MetadataListItem label="DPO advice">
            <WrittenText>{record.dpoAdvice}</WrittenText>
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );
}

function DpiaTab({
  access,
  activity,
  latestScreening,
  latestDpia,
  useHeavyPeek,
  activeLinkedPeek,
  onOpenScreening,
  onOpenDpia,
  onOpenLinked,
}: {
  access: WorkspaceAccess;
  activity: ProcessingActivity;
  latestScreening: DpiaScreening | null;
  latestDpia: DpiaRecord | null;
  useHeavyPeek: boolean;
  activeLinkedPeek: LinkedRecordPeekTarget | null;
  onOpenScreening: () => void;
  onOpenDpia: () => void;
  onOpenLinked: LinkedPeekOpener;
}) {
  const screeningsQuery = useDpiaScreeningsQuery(access, activity.id);
  const dpiaQuery = useDpiaRecordsQuery(access, activity.id);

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
  const showDpiaRegion =
    currentDpia !== null
    || supersededDpias.length > 0
    || activity.dpiaStatus === "required"
    || activity.dpiaStatus === "completed"
    || currentScreening?.outcome === "required";

  return (
    <>
      <Region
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
        <ContentStack>
          {activity.dpiaScreeningStale && (
            <Banner
              status="warning"
              collapsible={false}
              title="DPIA screening needs re-evaluation"
              description="High-risk flags on this activity changed after the latest screening. Update screening to confirm whether a DPIA is needed."
            />
          )}

          {currentScreening ? (
            <>
              <Facts placement="page">
                <MetadataListItem label="Outcome">
                  <DpiaScreeningOutcomeText
                    outcome={currentScreening.outcome}
                    approved={isApprovedDpiaDecision(currentDpia?.decision)}
                    stale={activity.dpiaScreeningStale}
                  />
                </MetadataListItem>
                <MetadataListItem label="Screened">
                  <Person
                    person={currentScreening.screenedBy}
                    inline
                    secondary={<DateText value={currentScreening.screenedAt} withTime />}
                  />
                </MetadataListItem>
                {currentScreening.approver && (
                  <MetadataListItem label="Approver">
                    <Person
                      person={currentScreening.approver}
                      inline
                      secondary={currentScreening.singleOperator ? NO_INDEPENDENT_APPROVER : undefined}
                    />
                  </MetadataListItem>
                )}
              </Facts>

              <Facts placement="stack">
                <MetadataListItem label="Triggered criteria">
                  {triggeredCriteria.length > 0 ? (
                    <TightStack>
                      {triggeredCriteria.map((key) => (
                        <Text key={key}>{dpiaScreeningQuestionLabels[key]}</Text>
                      ))}
                    </TightStack>
                  ) : (
                    <Text color="secondary">None of the nine Article 35 criteria selected</Text>
                  )}
                </MetadataListItem>
                {currentScreening.reason && (
                  <MetadataListItem label="Reason">
                    <WrittenText>{currentScreening.reason}</WrittenText>
                  </MetadataListItem>
                )}
              </Facts>

              <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show all 9 screening answers</Text>}>
                <ContentStack>
                  <Divider />
                  <Facts placement="pane" aria-label="DPIA screening answers">
                    {DPIA_SCREENING_QUESTION_KEYS.map((key) => (
                      <MetadataListItem key={key} label={dpiaScreeningQuestionLabels[key]}>
                        <Text color={currentScreening.answers[key] ? "primary" : "secondary"}>
                          {currentScreening.answers[key] ? "Yes" : "No"}
                        </Text>
                      </MetadataListItem>
                    ))}
                  </Facts>
                </ContentStack>
              </Collapsible>
            </>
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="Not screened yet"
              description="Check whether this activity needs a DPIA (GDPR Art. 35)."
            />
          )}
        </ContentStack>
      </Region>

      {showDpiaRegion && (
        <Region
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
          <ContentStack>
            {currentDpia ? (
              <DpiaRecordMetadata
                record={currentDpia}
                originLabel={activity.name}
                useHeavyPeek={useHeavyPeek}
                activeLinkedPeek={activeLinkedPeek}
                onOpenLinked={onOpenLinked}
              />
            ) : (activity.dpiaStatus === "required" || currentScreening?.outcome === "required") ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="DPIA required"
                description="Record the impact assessment, linked risks, mitigating measures, DPO advice, and approval decision."
              />
            ) : null}

            {supersededDpias.length > 0 && (
              <ContentStack>
                {currentDpia && <Divider />}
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
                    <ContentStack>
                      <Divider />
                      <DpiaRecordMetadata
                        record={record}
                        originLabel={activity.name}
                        useHeavyPeek={useHeavyPeek}
                        activeLinkedPeek={activeLinkedPeek}
                        onOpenLinked={onOpenLinked}
                      />
                    </ContentStack>
                  </Collapsible>
                ))}
              </ContentStack>
            )}
          </ContentStack>
        </Region>
      )}
    </>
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
  singleOperator?: boolean;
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
}: {
  access: WorkspaceAccess;
  activityId: string;
}) {
  const [page, setPage] = useState(1);
  useEffect(() => {
    setPage(1);
  }, [activityId]);

  const revisionsQuery = useProcessingActivityRevisionsQuery(access, activityId);
  const screeningsQuery = useDpiaScreeningsQuery(access, activityId);
  const dpiaQuery = useDpiaRecordsQuery(access, activityId);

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
        detail: rev.change === "reviewed" ? (rev.reviewNote ?? undefined) : undefined,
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
        singleOperator: screening.singleOperator,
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
        singleOperator: record.singleOperator,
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
    return <RegionSkeleton label="Loading activity" rows={3} />;
  }

  return (
    <Region title="Activity">
      <ContentStack>
        {failed && (
          <PageFailure
            kind="load"
            title="Some activity events could not be loaded."
            onRetry={() => {
              if (revisionsQuery.isError) revisionsQuery.refetch();
              if (screeningsQuery.isError) screeningsQuery.refetch();
              if (dpiaQuery.isError) dpiaQuery.refetch();
            }}
          />
        )}
        {pageEvents.length === 0 && loadingMore ? (
          <RegionSkeleton label="Loading older activity" rows={3} />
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
          <Rows kind="log" aria-label="Processing activity events">
            {pageEvents.map((event) => (
              <ListItem
                key={event.id}
                label={<Text weight="semibold">{event.title}</Text>}
                description={(
                  <ItemLines>
                    <Person
                      person={event.actor}
                      inline
                      secondary={[
                        event.singleOperator ? NO_INDEPENDENT_APPROVER : null,
                        <DateText value={event.at} withTime />,
                      ]}
                    />
                    {event.detail && <WrittenText>{event.detail}</WrittenText>}
                  </ItemLines>
                )}
              />
            ))}
          </Rows>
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
      </ContentStack>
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
  const host = usePageHostContext();
  const toast = useActionToast();
  const isNarrow = useIsNarrow();
  const useHeavyPeek = !isNarrow;
  const headingRef = useRef<HTMLHeadingElement>(null);

  const activeTab = parseRecordTab(search);
  const fromParam = new URLSearchParams(search).get("from") ?? undefined;
  const backHref = registerBreadcrumbHref(search);

  const [overlay, setOverlay] = useState<RecordOverlay>(null);
  const [linkedPeek, setLinkedPeek] = useState<LinkedRecordPeekTarget | null>(null);
  const [statusError, setStatusError] = useState("");

  function openOverlay(next: RecordOverlay) {
    if (next !== null) setLinkedPeek(null);
    setOverlay(next);
  }

  function handleOpenLinked(event: MouseEvent, target: LinkedRecordPeekTarget) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
    if (!useHeavyPeek && target.kind !== "scope") return;
    event.preventDefault();
    setOverlay(null);
    setLinkedPeek(target);
  }

  const { detail, notFound, isLoading, isError, refetch } = useProcessingActivityDetailQuery(
    access,
    activityId,
  );
  const statusMutation = useChangeActivityStatusMutation(access);

  const activity = detail?.activity;
  useRecordTitle(activity?.name);

  useEffect(() => {
    setLinkedPeek(null);
  }, [activeTab, activityId]);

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
        requestId: createRequestId(),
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

  const breadcrumbs = (current: string) => (
    <Breadcrumbs label="Processing activities navigation">
      <BreadcrumbItem href={backHref}>Processing activities</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (notFound) {
    return (
      <Page type="record" title="Processing activity" breadcrumbs={breadcrumbs("Not found")}>
        <EmptyState
          headingLevel={2}
          title="Processing activity not found"
          description="It may not exist in this workspace, or you may not have access to it."
          actions={<Link href={backHref} hasUnderline>Back to processing activities</Link>}
        />
      </Page>
    );
  }

  if (!activity) {
    if (isLoading) {
      return (
        <Page type="record" hideHeader>
          <ContentStack>
            <WayfindingBreadcrumbs
              areaBreadcrumbs={host?.areaBreadcrumbs}
              screenBreadcrumbs={breadcrumbs("Loading")}
            />
            <PageSkeleton kind="record" label="Loading processing activity" />
          </ContentStack>
        </Page>
      );
    }
    return (
      <Page type="record" title="Processing activity" breadcrumbs={breadcrumbs("Load error")}>
        <PageFailure
          kind="load"
          title="The processing activity could not be loaded."
          onRetry={refetch}
        />
      </Page>
    );
  }

  const currentDpiaForDrawer = matchingCurrentDpia(detail.latestScreening, detail.latestDpia);
  const displayDpiaStatus = effectiveDpiaStatus(activity.dpiaStatus, currentDpiaForDrawer);
  const activeLinkedPeek = overlay === null ? linkedPeek : null;

  const menuItems: MoreMenuProps["items"] =
    activity.status === "active"
      ? [
          { label: "Mark reviewed", onClick: () => openOverlay("review") },
          { label: "Change owner", onClick: () => openOverlay("owner") },
          { label: "Change review interval", onClick: () => openOverlay("interval") },
          { label: "Screen for DPIA", onClick: () => openOverlay("screen") },
          ...(displayDpiaStatus === "required" || displayDpiaStatus === "completed" || currentDpiaForDrawer !== null
            ? [{
                label: currentDpiaForDrawer !== null || displayDpiaStatus === "completed" ? "Update DPIA" : "Record DPIA",
                onClick: () => openOverlay("dpia"),
              }]
            : []),
          { type: "divider" as const },
          {
            label: "Retire activity",
            variant: "destructive" as const,
            onClick: () => { setStatusError(""); openOverlay("retire"); },
          },
        ]
      : [
          {
            label: "Reactivate activity",
            onClick: () => { setStatusError(""); openOverlay("reactivate"); },
          },
        ];

  const overlays = (
    <>
      <OverlayPresence value={activeLinkedPeek}>
        {(target) => (
          <ProcessingActivityLinkedPeek
            access={access}
            target={target}
            originLabel={activity.name}
            onAccessChange={onAccessChange}
            onClose={() => setLinkedPeek(null)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay === "edit"}>
        <ProcessingActivityFormDrawer
          access={access}
          activity={activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "screen"}>
        <DpiaScreeningDrawer
          access={access}
          activity={activity}
          latestScreening={detail.latestScreening}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "dpia"}>
        <DpiaRecordDrawer
          access={access}
          activity={activity}
          latestDpia={currentDpiaForDrawer}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "review"}>
        <MarkReviewedDialog
          access={access}
          activity={activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "owner"}>
        <ChangeOwnerDialog
          access={access}
          activity={activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "interval"}>
        <ChangeReviewIntervalDialog
          access={access}
          activity={activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "retire"}>
        <ConfirmDialog
          onClose={() => setOverlay(null)}
          title={`Retire ${activity.name}?`}
          description="The activity moves to Retired status. All earlier revisions and DPIA history stay readable and included in historical as-of exports."
          error={statusError || undefined}
          actionLabel="Retire activity"
          cancelLabel="Cancel"
          isBusy={statusMutation.isPending}
          onConfirm={() => void confirmStatusChange(activity, "retired")}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "reactivate"}>
        <ConfirmDialog
          onClose={() => setOverlay(null)}
          title={`Reactivate ${activity.name}?`}
          description="The activity returns to Active status and is included in current Article 30 exports."
          error={statusError || undefined}
          actionLabel="Reactivate activity"
          cancelLabel="Cancel"
          isBusy={statusMutation.isPending}
          onConfirm={() => void confirmStatusChange(activity, "active")}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={breadcrumbs(activity.name)}
      title={activity.name}
      status={<ActivityLifecycleText status={activity.status} />}
      description={activity.purpose}
      headingRef={headingRef}
      primaryAction={
        activity.status === "active" ? (
          <Button label="Edit activity" variant="primary" onClick={() => openOverlay("edit")} />
        ) : undefined
      }
      secondaryActions={
        <MoreMenu label={`More actions for ${activity.name}`} alignment="end" items={menuItems} />
      }
      notice={isError ? (
        <PageFailure
          kind="refresh"
          announcement="alert"
          title="The processing activity could not be refreshed."
          description="Showing the last loaded record."
          onRetry={refetch}
        />
      ) : undefined}
      tabs={(
        <TabList
          role="tablist"
          value={activeTab}
          onChange={(value) => setTab(value as ProcessingActivityRecordTab)}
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
      )}
      facts={(
        <Facts placement="page">
          <MetadataListItem label="Role">
            <Text>{processingRoleLabels[activity.role]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Owner">
            <Person person={activity.ownerActive ? activity.owner : null} />
          </MetadataListItem>
          <MetadataListItem label="DPIA">
            <DpiaStatusText status={displayDpiaStatus} stale={activity.dpiaScreeningStale} />
          </MetadataListItem>
          <MetadataListItem label="Next review">
            <ActivityReviewText activity={activity} />
          </MetadataListItem>
        </Facts>
      )}
      overlays={overlays}
    >
      <TabPanel
        id={`processing-activity-panel-${activeTab}`}
        aria-labelledby={`processing-activity-tab-${activeTab}`}
      >
        {activeTab === "details" && (
          <DetailsTab
            activity={activity}
            useHeavyPeek={useHeavyPeek}
            activeLinkedPeek={activeLinkedPeek}
            onOpenLinked={handleOpenLinked}
          />
        )}
        {activeTab === "dpia" && (
          <DpiaTab
            access={access}
            activity={activity}
            latestScreening={detail.latestScreening}
            latestDpia={detail.latestDpia}
            useHeavyPeek={useHeavyPeek}
            activeLinkedPeek={activeLinkedPeek}
            onOpenScreening={() => openOverlay("screen")}
            onOpenDpia={() => openOverlay("dpia")}
            onOpenLinked={handleOpenLinked}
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
          <ActivityTab access={access} activityId={activity.id} />
        )}
      </TabPanel>
    </Page>
  );
}
