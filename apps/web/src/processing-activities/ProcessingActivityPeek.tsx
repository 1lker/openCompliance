import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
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
  legalBasisKeys,
  matchingCurrentDpia,
  processingRoleKeys,
  type ProcessingActivity,
  type ProcessingActivityDetail,
} from "./types";
import { PeekNotFound } from "../ui/states";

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
  const { t } = useTranslation("privacy");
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
              { label: t("processing.markReviewed"), onClick: () => onAction("review", activity) },
              { label: t("processing.changeInterval"), onClick: () => onAction("interval", activity) },
              { label: t("processing.screen"), onClick: () => onAction("screen", activity, detail) },
              ...(displayDpiaStatus === "required" || displayDpiaStatus === "completed" || currentDpia !== null
                ? [{
                    label: currentDpia !== null || displayDpiaStatus === "completed" ? t("processing.updateDpia") : t("processing.recordDpia"),
                    onClick: () => onAction("dpia", activity, detail),
                  }]
                : []),
              { type: "divider" as const },
              { label: t("processing.retire"), variant: "destructive" as const, onClick: () => onAction("retire", activity) },
            ]
          : [{ label: t("processing.reactivate"), onClick: () => onAction("reactivate", activity) }]),
      ]
    : [];

  const linkedRecords = activity
    ? [
      activity.processors.length > 0 && t("processing.processorCount", {
        count: activity.processors.length, number: formatInlineCount(activity.processors.length),
      }),
      activity.securityMeasures.length > 0 && t("processing.measureCount", {
        count: activity.securityMeasures.length, number: formatInlineCount(activity.securityMeasures.length),
      }),
      activity.systems.length > 0 && t("processing.systemCount", {
        count: activity.systems.length, number: formatInlineCount(activity.systems.length),
      }),
    ].filter((part): part is string => typeof part === "string")
    : [];

  const title = activity?.name ?? (notFound ? t("processing.notFound") : t("processing.processingActivity"));
  const subtitle = activity
    ? t("processing.revisionEvent", { number: formatInlineCount(activity.revision), change: t(processingRoleKeys[activity.role]) })
    : undefined;

  const footer = activity ? (
    <>
      <Button label={t("processing.openRecord")} variant="secondary" href={fullRecordHref} />
      {activity.status === "active" && (
        <Button label={t("processing.edit")} variant="primary" onClick={() => onAction("edit", activity)} />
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
          label={t("processing.moreActions", { name: activity.name })}
          alignment="end"
          items={menuItems}
        />
      ) : undefined}
      footer={footer}
      focusKey={activityId}
    >
      {notFound ? (
        <PeekNotFound title={t("processing.notFound")} description={t("processing.notFoundHint")} />
      ) : !activity && isLoading ? (
        <PeekSkeleton label={t("processing.loadingActivity")} />
      ) : !activity && isError ? (
        <PageFailure
          kind="load"
          title={t("processing.refreshActivityFailed")}
          action={<RetryButton onClick={refetch} />}
        />
      ) : activity ? (
        <>
          <ContentStack>
            {isError && (
              <PageFailure
                kind="refresh"
                announcement="alert"
                title={t("processing.refreshActivityFailed")}
                description={t("processing.lastSummary")}
                action={<RetryButton onClick={refetch} />}
              />
            )}
            <Facts placement="peek">
              <MetadataListItem label={t("processing.owner")} icon={<Icon icon="oc:factOwner" size="sm" color="secondary" />}>
                <OwnerField
                  access={access}
                  owner={activity.ownerActive ? activity.owner : null}
                  canChange={activity.status === "active"}
                  onSave={(memberId, requestId) => ownerSave.save(activity, memberId, requestId)}
                  onReload={() => ownerSave.reload(activity.id)}
                />
              </MetadataListItem>
              <MetadataListItem label={t("processing.dpia")} icon={<Icon icon="oc:evidence" size="sm" color="secondary" />}>
                <InlineFacts
                  tone="body"
                  items={[
                    <DpiaStatusText key="status" status={displayDpiaStatus} stale={activity.dpiaScreeningStale} />,
                    currentDpia ? t("processing.versionNumber", { number: formatInlineCount(currentDpia.version) }) : null,
                  ]}
                />
              </MetadataListItem>
              <MetadataListItem label={t("processing.nextReview")} icon={<Icon icon="oc:factDate" size="sm" color="secondary" />}>
                <ActivityReviewText activity={activity} />
              </MetadataListItem>
              <MetadataListItem label={t("processing.reviewInterval")} icon={<Icon icon="oc:activityLog" size="sm" color="secondary" />}>
                <Text>{formatReviewInterval(activity.reviewIntervalDays)}</Text>
              </MetadataListItem>
              {(activity.legalBasis || activity.role === "controller") && (
                <MetadataListItem label={t("processing.legalBasis")} icon={<Icon icon="oc:inForce" size="sm" color="secondary" />}>
                  {activity.legalBasis
                    ? <Text>{t(legalBasisKeys[activity.legalBasis])}</Text>
                    : <MissingLegalBasisText />}
                </MetadataListItem>
              )}
              {activity.retentionPeriod && (
                <MetadataListItem label={t("processing.retention")} icon={<Icon icon="oc:evidenceRetention" size="sm" color="secondary" />}>
                  <Text>{activity.retentionPeriod}</Text>
                </MetadataListItem>
              )}
              {linkedRecords.length > 0 && (
                <MetadataListItem label={t("processing.linkedRecords")} icon={<Icon icon="oc:personalLink" size="sm" color="secondary" />}>
                  <Text>{linkedRecords.join(" · ")}</Text>
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>

          <PeekBlock title={t("processing.purpose")}>
            <WrittenText>{activity.purpose}</WrittenText>
          </PeekBlock>
        </>
      ) : null}
    </PeekPanel>
  );
}
