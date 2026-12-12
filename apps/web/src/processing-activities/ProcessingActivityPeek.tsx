import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { ContentStack, Facts, PageFailure, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { OwnerField } from "../ui/people/OwnerField";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { useActivityOwnerSave } from "./ownerSave";
import {
  ActivityLifecycleText,
  ActivityReviewText,
  DpiaStatusText,
  MissingLegalBasisText,
} from "./ProcessingActivityStatus";
import { useProcessingActivityDetailQuery } from "./queries";
import { buildRecordHref } from "./route";
import {
  dpiaStatusLabels,
  effectiveDpiaStatus,
  formatReviewInterval,
  legalBasisLabels,
  matchingCurrentDpia,
  processingRoleLabels,
  type ProcessingActivity,
  type ProcessingActivityDetail,
} from "./types";

export type PeekAction =
  | "edit"
  | "review"
  | "owner"
  | "interval"
  | "screen"
  | "dpia"
  | "retire"
  | "reactivate";

/**
 * Heavy-record peek for a processing activity (DESIGN.md 1.2 & 1.3), composed from `PeekPanel`.
 * Shows lifecycle/review status, at most 6 summary facts, purpose, tab links, Prev/Next (J/K),
 * MoreMenu single-fact actions, and footer `Open full record` + primary action.
 */
export default function ProcessingActivityPeek({
  access,
  activityId,
  listedActivity,
  returnQuery,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onAction,
}: {
  access: WorkspaceAccess;
  activityId: string;
  listedActivity?: ProcessingActivity;
  returnQuery: string;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onAction: (action: PeekAction, activity: ProcessingActivity, detail?: ProcessingActivityDetail) => void;
}) {
  const { detail, notFound, isLoading, isError, refetch } = useProcessingActivityDetailQuery(
    access,
    activityId,
  );
  const activity = detail?.activity ?? listedActivity;
  const ownerSave = useActivityOwnerSave(access);

  const fullRecordHref = buildRecordHref(activityId, { from: returnQuery || undefined });
  const dpiaTabHref = buildRecordHref(activityId, { tab: "dpia", from: returnQuery || undefined });
  const revisionsTabHref = buildRecordHref(activityId, { tab: "revisions", from: returnQuery || undefined });
  const activityTabHref = buildRecordHref(activityId, { tab: "activity", from: returnQuery || undefined });

  const currentDpia = detail ? matchingCurrentDpia(detail.latestScreening, detail.latestDpia) : null;
  const displayDpiaStatus = activity ? effectiveDpiaStatus(activity.dpiaStatus, currentDpia) : "unscreened";

  const menuItems: MoreMenuProps["items"] = activity
    ? [
        ...(activity.status === "active"
          ? [
              { label: "Mark reviewed", onClick: () => onAction("review", activity) },
              { label: "Change review interval", onClick: () => onAction("interval", activity) },
              { label: "Screen for DPIA", onClick: () => onAction("screen", activity, detail) },
              ...(displayDpiaStatus === "required" || displayDpiaStatus === "completed" || currentDpia !== null
                ? [{
                    label: currentDpia !== null || displayDpiaStatus === "completed" ? "Update DPIA" : "Record DPIA",
                    onClick: () => onAction("dpia", activity, detail),
                  }]
                : []),
              { type: "divider" as const },
              { label: "Retire activity", variant: "destructive" as const, onClick: () => onAction("retire", activity) },
            ]
          : [{ label: "Reactivate activity", onClick: () => onAction("reactivate", activity) }]),
      ]
    : [];

  const title = activity?.name ?? (notFound ? "Processing activity not found" : "Processing activity");
  const subtitle = activity
    ? `Revision ${activity.revision} · ${processingRoleLabels[activity.role]}`
    : undefined;

  const footer = activity ? (
    <>
      <Button label="Open full record" variant="secondary" href={fullRecordHref} />
      {activity.status === "active" && (
        <Button label="Edit activity" variant="primary" onClick={() => onAction("edit", activity)} />
      )}
    </>
  ) : undefined;

  return (
    <PeekPanel
      title={title}
      subtitle={subtitle}
      isOpen
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={activity && menuItems.length > 0 ? (
        <MoreMenu
          label={`More actions for ${activity.name}`}
          alignment="end"
          items={menuItems}
        />
      ) : undefined}
      footer={footer}
      focusKey={activityId}
    >
      {notFound ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title="Processing activity not found"
          description="It may not exist in this workspace or may have been removed from view."
        />
      ) : !activity && isLoading ? (
        <PeekSkeleton label="Loading processing activity" />
      ) : !activity && isError ? (
        <PageFailure
          kind="load"
          title="Could not refresh processing activity."
          onRetry={refetch}
        />
      ) : activity ? (
        <>
          <ContentStack>
            <ActivityLifecycleText status={activity.status} />
            {isError && (
              <PageFailure
                kind="refresh"
                announcement="alert"
                title="Could not refresh processing activity."
                description="Showing the last loaded summary."
                onRetry={refetch}
              />
            )}
            <Facts placement="peek">
              <MetadataListItem label="Owner">
                <OwnerField
                  access={access}
                  owner={activity.ownerActive ? activity.owner : null}
                  canChange={activity.status === "active"}
                  onSave={(memberId, requestId) => ownerSave.save(activity, memberId, requestId)}
                  onReload={() => ownerSave.reload(activity.id)}
                />
              </MetadataListItem>
              <MetadataListItem label="DPIA">
                <DpiaStatusText status={displayDpiaStatus} stale={activity.dpiaScreeningStale} />
              </MetadataListItem>
              <MetadataListItem label="Next review">
                <ActivityReviewText activity={activity} />
              </MetadataListItem>
              <MetadataListItem label="Review interval">
                <Text>{formatReviewInterval(activity.reviewIntervalDays)}</Text>
              </MetadataListItem>
              {(activity.legalBasis || activity.role === "controller") && (
                <MetadataListItem label="Legal basis">
                  {activity.legalBasis
                    ? <Text>{legalBasisLabels[activity.legalBasis]}</Text>
                    : <MissingLegalBasisText />}
                </MetadataListItem>
              )}
              {activity.retentionPeriod && (
                <MetadataListItem label="Retention">
                  <Text>{activity.retentionPeriod}</Text>
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>

          <PeekBlock title="Purpose">
            <WrittenText>{activity.purpose}</WrittenText>
          </PeekBlock>

          <PeekBlock title="Record sections">
            <Rows aria-label="Record sections">
              <ListItem
                label={<Link href={fullRecordHref}>Details</Link>}
                endContent={(
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {activity.processors.length + activity.securityMeasures.length + activity.systems.length} linked
                  </Text>
                )}
              />
              <ListItem
                label={<Link href={dpiaTabHref}>DPIA</Link>}
                endContent={(
                  <Text type="supporting" color="secondary">
                    {currentDpia
                      ? `Version ${currentDpia.version}`
                      : dpiaStatusLabels[displayDpiaStatus]}
                  </Text>
                )}
              />
              <ListItem
                label={<Link href={revisionsTabHref}>Revisions</Link>}
                endContent={(
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {activity.revision}
                  </Text>
                )}
              />
              <ListItem
                label={<Link href={activityTabHref}>Activity</Link>}
                endContent={<Text type="supporting" color="secondary">History</Text>}
              />
            </Rows>
          </PeekBlock>
        </>
      ) : null}
    </PeekPanel>
  );
}
