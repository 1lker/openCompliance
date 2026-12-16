import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { ContentStack, Facts, InlineFacts, PageFailure } from "../ui/layout";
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
 * Shows lifecycle/review status, summary facts, purpose, Prev/Next (J/K),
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

  const linkedRecords = activity
    ? [
      activity.processors.length > 0 && `${activity.processors.length} ${activity.processors.length === 1 ? "processor" : "processors"}`,
      activity.securityMeasures.length > 0 && `${activity.securityMeasures.length} ${activity.securityMeasures.length === 1 ? "security measure" : "security measures"}`,
      activity.systems.length > 0 && `${activity.systems.length} ${activity.systems.length === 1 ? "system" : "systems"}`,
    ].filter((part): part is string => typeof part === "string")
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
      status={activity ? <ActivityLifecycleText status={activity.status} /> : undefined}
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
          headingLevel={3}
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
                <InlineFacts
                  tone="body"
                  items={[
                    <DpiaStatusText key="status" status={displayDpiaStatus} stale={activity.dpiaScreeningStale} />,
                    currentDpia ? `Version ${currentDpia.version}` : null,
                  ]}
                />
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
              {linkedRecords.length > 0 && (
                <MetadataListItem label="Linked records">
                  <Text>{linkedRecords.join(" · ")}</Text>
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>

          <PeekBlock title="Purpose">
            <WrittenText>{activity.purpose}</WrittenText>
          </PeekBlock>
        </>
      ) : null}
    </PeekPanel>
  );
}
