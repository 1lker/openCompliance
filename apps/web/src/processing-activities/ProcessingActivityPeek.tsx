import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { ActivityLifecycleText, ActivityReviewText, DpiaStatusText } from "./ProcessingActivityStatus";
import { useProcessingActivityDetailQuery } from "./queries";
import { buildRecordHref } from "./route";
import {
  dpiaStatusLabels,
  formatReviewInterval,
  legalBasisLabels,
  matchingCurrentDpia,
  processingRoleArticleLabels,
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

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

/**
 * Heavy-record peek for a processing activity (DESIGN.md 1.2 & 1.3), composed from `InfoDrawer`.
 * Shows lifecycle/review status, at most 6 summary facts, purpose, tab links, Prev/Next (J/K),
 * MoreMenu single-fact actions, and footer `Open full record` + primary action.
 */
export default function ProcessingActivityPeek({
  access,
  activityId,
  listedActivity,
  returnQuery,
  hasPrevious,
  hasNext,
  shortcutsEnabled = true,
  onPrevious,
  onNext,
  onClose,
  onAction,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  activityId: string;
  listedActivity?: ProcessingActivity;
  returnQuery: string;
  hasPrevious: boolean;
  hasNext: boolean;
  shortcutsEnabled?: boolean;
  onPrevious: () => void;
  onNext: () => void;
  onClose: () => void;
  onAction: (action: PeekAction, activity: ProcessingActivity, detail?: ProcessingActivityDetail) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { detail, notFound, isLoading, isError, refetch } = useProcessingActivityDetailQuery(
    access,
    activityId,
    onAccessChange,
  );
  const activity = detail?.activity ?? listedActivity;

  useEffect(() => {
    if (!shortcutsEnabled) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (isEditableTarget(event.target)) return;
      if (event.key === "j" || event.key === "J") {
        if (hasNext) {
          event.preventDefault();
          onNext();
        }
      } else if (event.key === "k" || event.key === "K") {
        if (hasPrevious) {
          event.preventDefault();
          onPrevious();
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [hasNext, hasPrevious, onNext, onPrevious, shortcutsEnabled]);

  const fullRecordHref = buildRecordHref(activityId, { from: returnQuery || undefined });
  const dpiaTabHref = buildRecordHref(activityId, { tab: "dpia", from: returnQuery || undefined });
  const revisionsTabHref = buildRecordHref(activityId, { tab: "revisions", from: returnQuery || undefined });
  const activityTabHref = buildRecordHref(activityId, { tab: "activity", from: returnQuery || undefined });

  const menuItems: MoreMenuProps["items"] = activity
    ? [
        ...(activity.status === "active"
          ? [
              { label: "Mark reviewed", onClick: () => onAction("review", activity) },
              { label: "Change owner", onClick: () => onAction("owner", activity) },
              { label: "Change review interval", onClick: () => onAction("interval", activity) },
              { label: "Screen for DPIA", onClick: () => onAction("screen", activity, detail) },
              ...(activity.dpiaStatus === "required" || activity.dpiaStatus === "completed"
                ? [{
                    label: activity.dpiaStatus === "completed" ? "Update DPIA" : "Record DPIA",
                    onClick: () => onAction("dpia", activity, detail),
                  }]
                : []),
              { type: "divider" as const },
              { label: "Retire activity", variant: "destructive" as const, onClick: () => onAction("retire", activity) },
            ]
          : [{ label: "Reactivate activity", onClick: () => onAction("reactivate", activity) }]),
      ]
    : [];

  const currentDpia = detail ? matchingCurrentDpia(detail.latestScreening, detail.latestDpia) : null;
  const title = activity?.name ?? (notFound ? "Processing activity not found" : "Processing activity");
  const subtitle = activity
    ? `Revision ${activity.revision} · ${processingRoleArticleLabels[activity.role]}`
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
    <InfoDrawer title={title} subtitle={subtitle} isOpen onClose={onClose} footer={footer}>
      <VStack gap={4}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          {activity ? <ActivityLifecycleText status={activity.status} /> : <span />}
          <HStack gap={1} vAlign="center">
            <Tooltip content="Previous activity (K)" placement="below">
              <IconButton
                label="Previous activity"
                icon={<Icon icon="chevronLeft" size="sm" />}
                variant="ghost"
                size="sm"
                isDisabled={!hasPrevious}
                onClick={onPrevious}
              />
            </Tooltip>
            <Tooltip content="Next activity (J)" placement="below">
              <IconButton
                label="Next activity"
                icon={<Icon icon="chevronRight" size="sm" />}
                variant="ghost"
                size="sm"
                isDisabled={!hasNext}
                onClick={onNext}
              />
            </Tooltip>
            {activity && menuItems.length > 0 && (
              <MoreMenu label={`More actions for ${activity.name}`} size="sm" alignment="end" items={menuItems} />
            )}
          </HStack>
        </HStack>

        {isError && (
          <Banner
            status="error"
            role="alert"
            collapsible={false}
            title="Could not refresh processing activity."
            description={activity ? "Showing the last loaded summary." : undefined}
            endContent={<Button label="Retry" variant="secondary" onClick={refetch} />}
          />
        )}

        {notFound ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title="Processing activity not found"
            description="It may not exist in this workspace or may have been removed from view."
          />
        ) : !activity && isLoading ? (
          <VStack gap={3} role="status" aria-busy="true" aria-label="Loading processing activity">
            <Skeleton width="80%" height="var(--spacing-5)" />
            <Skeleton width="100%" height="var(--spacing-8)" />
            <Skeleton width="100%" height="var(--spacing-8)" />
            <Skeleton width="70%" height="var(--spacing-5)" />
          </VStack>
        ) : activity ? (
          <>
            <MetadataList>
              <MetadataListItem label="Owner">
                <Person person={activity.ownerActive ? activity.owner : null} />
              </MetadataListItem>
              <MetadataListItem label="DPIA">
                <DpiaStatusText status={activity.dpiaStatus} stale={activity.dpiaScreeningStale} />
              </MetadataListItem>
              <MetadataListItem label="Next review">
                <ActivityReviewText activity={activity} />
              </MetadataListItem>
              <MetadataListItem label="Review interval">
                <Text>{formatReviewInterval(activity.reviewIntervalDays)}</Text>
              </MetadataListItem>
              <MetadataListItem label="Legal basis">
                {activity.legalBasis
                  ? <Text>{legalBasisLabels[activity.legalBasis]}</Text>
                  : <Text color="secondary">Not recorded</Text>}
              </MetadataListItem>
              <MetadataListItem label="Retention">
                {activity.retentionPeriod
                  ? <Text>{activity.retentionPeriod}</Text>
                  : <Text color="secondary">Not recorded</Text>}
              </MetadataListItem>
            </MetadataList>

            <Divider />

            <VStack gap={1}>
              <Heading level={3} accessibilityLevel={2}>Purpose</Heading>
              <WrittenText>{activity.purpose}</WrittenText>
            </VStack>

            <Divider />

            <VStack gap={1}>
              <Heading level={3} accessibilityLevel={2}>Record sections</Heading>
              <List aria-label="Record sections" hasDividers edge="flush">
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
                        : dpiaStatusLabels[activity.dpiaStatus]}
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
              </List>
            </VStack>
          </>
        ) : null}
      </VStack>
    </InfoDrawer>
  );
}
