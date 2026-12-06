import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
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
import { Panel } from "../ui/Panel";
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

function DetailsTab({ activity, narrow }: { activity: ProcessingActivity; narrow: boolean }) {
  const labelConfig = narrow ? { position: "top" as const } : undefined;
  return (
    <VStack gap={5}>
      <Region title="Processing details">
        <Panel layout="padded">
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
                    <WrittenText type="supporting" color="secondary">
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
                  {activity.reviewNote ? ` · ${activity.reviewNote}` : ""}
                </Text>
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
        </Panel>
      </Region>

      <Region title="Linked records">
        <Panel layout="padded">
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
        </Panel>
      </Region>
    </VStack>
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
  const currentDpia = latestDpia ?? dpiaQuery.records[0] ?? null;
  const triggeredCriteria = currentScreening
    ? DPIA_SCREENING_QUESTION_KEYS.filter((key) => currentScreening.answers[key])
    : [];
  const canRecordDpia =
    activity.status === "active"
    && (activity.dpiaStatus === "required" || activity.dpiaStatus === "completed" || currentScreening?.outcome === "required");

  return (
    <VStack gap={5}>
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
          <Panel layout="padded">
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
          </Panel>
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title="Not screened yet"
            description="Screen this activity against GDPR Article 35 criteria to decide whether a DPIA is needed."
          />
        )}
      </ActionRegion>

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
        {currentDpia ? (
          <Panel layout="padded">
            <MetadataList label={labelConfig}>
              <MetadataListItem label="Decision">
                <DpiaDecisionText decision={currentDpia.decision} />
              </MetadataListItem>
              <MetadataListItem label="Approver">
                <HStack gap={1.5} wrap="wrap" vAlign="center">
                  <Person person={currentDpia.approver} inline />
                  <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
                  <Text type="supporting" color="secondary">
                    Decided <DateText value={currentDpia.decidedAt} withTime />
                  </Text>
                </HStack>
              </MetadataListItem>
              <MetadataListItem label="Description">
                <WrittenText>{currentDpia.description}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label="Necessity and proportionality">
                <WrittenText>{currentDpia.necessityAndProportionality}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label="Linked risks">
                {currentDpia.risks.length > 0 ? (
                  <VStack as="ul" gap={1}>
                    {currentDpia.risks.map((risk) => (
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
                <WrittenText>{currentDpia.measures}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label="DPO advice">
                {currentDpia.dpoAdvice ? (
                  <WrittenText>{currentDpia.dpoAdvice}</WrittenText>
                ) : (
                  <Text color="secondary">Not recorded</Text>
                )}
              </MetadataListItem>
              <MetadataListItem label="Recorded by">
                <HStack gap={1.5} wrap="wrap" vAlign="center">
                  <Person person={currentDpia.recordedBy} inline />
                  <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
                  <Text type="supporting" color="secondary">
                    <DateText value={currentDpia.recordedAt} withTime />
                  </Text>
                </HStack>
              </MetadataListItem>
            </MetadataList>
          </Panel>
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
      </ActionRegion>
    </VStack>
  );
}

interface ActivityTimelineEvent {
  id: string;
  at: string;
  title: string;
  actor: PersonRecord;
  detail?: string;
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
  const revisionsQuery = useProcessingActivityRevisionsQuery(access, activityId, onAccessChange);
  const screeningsQuery = useDpiaScreeningsQuery(access, activityId, onAccessChange);
  const dpiaQuery = useDpiaRecordsQuery(access, activityId, onAccessChange);

  const loading =
    revisionsQuery.isLoading && screeningsQuery.isLoading && dpiaQuery.isLoading;
  const failed = revisionsQuery.isError || screeningsQuery.isError || dpiaQuery.isError;

  const events = useMemo<ActivityTimelineEvent[]>(() => {
    const combined: ActivityTimelineEvent[] = [
      ...revisionsQuery.revisions.map((rev) => ({
        id: `rev-${rev.revision}`,
        at: rev.revisedAt,
        title: `Revision ${rev.revision} · ${processingActivityChangeLabel(rev.change)}`,
        actor: rev.revisedBy,
        detail: rev.reviewNote ?? undefined,
      })),
      ...screeningsQuery.screenings.map((screening) => ({
        id: `screening-${screening.id}`,
        at: screening.screenedAt,
        title: `DPIA screening · ${dpiaScreeningOutcomeLabels[screening.outcome]}`,
        actor: screening.screenedBy,
        detail: screening.reason ?? undefined,
      })),
      ...dpiaQuery.records.map((record) => ({
        id: `dpia-${record.id}`,
        at: record.recordedAt,
        title: `DPIA version ${record.version} · ${dpiaDecisionLabels[record.decision]}`,
        actor: record.recordedBy,
      })),
    ];
    return combined.sort((left, right) => Date.parse(right.at) - Date.parse(left.at));
  }, [dpiaQuery.records, revisionsQuery.revisions, screeningsQuery.screenings]);

  if (loading && events.length === 0) {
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
                revisionsQuery.refetch();
                screeningsQuery.refetch();
                dpiaQuery.refetch();
              }}
            />
          )}
        />
      )}
      {events.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No activity recorded yet"
          description="Revisions, reviews and DPIA events for this processing activity appear here."
        />
      ) : (
        <Panel layout="padded">
          <List aria-label="Processing activity events" hasDividers edge="flush">
            {events.map((event) => (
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
        </Panel>
      )}
    </Region>
  );
}

/**
 * Pattern 1 heavy record page for `/processing-activities/$activityId`.
 * Top-to-bottom reading order (DESIGN-GATE Check 1):
 * Breadcrumbs -> PageHeader -> horizontal MetadataList facts strip (`Panel`, 5 facts) -> TabList -> sections.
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
      <VStack gap={4}>
        {breadcrumbs}
        <EmptyState
          headingLevel={1}
          title="Processing activity not found"
          description="It may not exist in this workspace, or you may not have access to it."
          actions={<Link href={backHref}>Back to processing activities</Link>}
        />
      </VStack>
    );
  }

  if (!activity) {
    return (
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
    );
  }

  const menuItems: MoreMenuProps["items"] =
    activity.status === "active"
      ? [
          { label: "Mark reviewed", onClick: () => setOverlay("review") },
          { label: "Change owner", onClick: () => setOverlay("owner") },
          { label: "Change review interval", onClick: () => setOverlay("interval") },
          { label: "Screen for DPIA", onClick: () => setOverlay("screen") },
          ...(activity.dpiaStatus === "required" || activity.dpiaStatus === "completed"
            ? [{ label: "Record DPIA", onClick: () => setOverlay("dpia") }]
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
    <VStack gap={4}>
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
          <MoreMenu label={`More actions for ${activity.name}`} size="lg" alignment="end" items={menuItems} />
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

      <Panel layout="padded">
        <MetadataList orientation="horizontal" columns="multi">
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
      </Panel>

      <TabList
        role="tablist"
        value={activeTab}
        onChange={(value) => setTab(value as ProcessingActivityRecordTab)}
        hasDivider
        aria-label="Processing activity sections"
      >
        <Tab value="details" label="Details" panelId="processing-activity-panel-details" />
        <Tab value="dpia" label="DPIA" panelId="processing-activity-panel-dpia" />
        <Tab
          value="revisions"
          label="Revisions"
          panelId="processing-activity-panel-revisions"
          endContent={<Text type="supporting" hasTabularNumbers>{activity.revision}</Text>}
        />
        <Tab value="activity" label="Activity" panelId="processing-activity-panel-activity" />
      </TabList>

      <div id={`processing-activity-panel-${activeTab}`} role="tabpanel">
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
          latestDpia={detail.latestDpia}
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
  );
}
