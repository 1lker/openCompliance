import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, ItemLines, PageFailure } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { OwnerField } from "../ui/people/OwnerField";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { dsrKeys, getDataSubjectRequest } from "./api";
import {
  DsrArt19Text,
  DsrDeadlineText,
  DsrOutcomeText,
  DsrQueueStateText,
  DsrVerificationText,
} from "./DsrStatus";
import {
  DSR_PRIMARY_ACTION_LABELS,
  deadlineModifierNote,
  dsrFullTitle,
  dsrPrimaryAction,
  formatRightTypes,
  intakeChannelLabel,
  isDsrClosed,
  type DsrPrimaryActionKind,
} from "./format";
import { useDsrOwnerSave } from "./ownerSave";
import type { DataSubjectRequestDetail, DataSubjectRequestSummary, DsrWorkflowSteps } from "./types";
import { PeekNotFound } from "../ui/states";

function countCompletedSteps(steps: DsrWorkflowSteps): number {
  return [
    steps.intakeDone,
    steps.verificationDone,
    steps.assessmentDone,
    steps.executionDone,
    steps.deliveryDone,
  ].filter(Boolean).length;
}

/**
 * DESIGN.md §1.3 / Astryx `incident-console` side inspector: non-modal side peek over the register
 * built on shared `PeekPanel` (`hasScrim={false}`, header `Previous`/`Next` icon buttons with
 * `K`/`J` shortcuts, start-aligned `MetadataList` facts, and full-record link in the footer).
 */
export function DsrPeekDrawer({
  access,
  requestId,
  summary,
  detailHref,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onPrimaryAction,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  requestId: string;
  summary: DataSubjectRequestSummary | null;
  detailHref: string;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onPrimaryAction?: (action: DsrPrimaryActionKind, detail: DataSubjectRequestDetail) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const ownerSave = useDsrOwnerSave(access);
  const detailQuery = useQuery({
    queryKey: dsrKeys.detail(access, requestId),
    queryFn: ({ signal }) => getDataSubjectRequest(requestId, signal),
  });

  const failure = detailQuery.error;
  const detail = detailQuery.data?.request ?? null;
  const record = detail ?? summary;
  const notFound = failure instanceof ApiError && (failure.status === 404 || failure.status === 400);
  const title = record ? dsrFullTitle(record) : t("dsr.requestTitle");
  const subtitle = t("dsr.requestTitle");
  const primaryAction = detail && detailQuery.data?.canManage ? dsrPrimaryAction(detail, true) : null;

  const footer = !notFound ? (
    <>
      <Button label={t("dsr.openFull")} variant="secondary" href={detailHref} />
      {primaryAction && detail && onPrimaryAction && (
        <Button
          label={DSR_PRIMARY_ACTION_LABELS[primaryAction]}
          variant="primary"
          onClick={() => onPrimaryAction(primaryAction, detail)}
        />
      )}
    </>
  ) : undefined;

  return (
    <PeekPanel
      title={title}
      subtitle={subtitle}
      status={record ? <DsrQueueStateText state={record.queueState} clockPaused={record.clockPaused} /> : undefined}
      isOpen
      focusKey={requestId}
      onClose={onClose}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      footer={footer}
    >
      {notFound ? (
        <PeekNotFound title={t("dsr.requestNotFound")} description={access.role === "reviewer"
              ? t("dsr.missingReviewer")
              : t("dsr.missingWorkspace")} />
      ) : !record && detailQuery.isPending ? (
        <PeekSkeleton label={t("dsr.loadingPreview")} />
      ) : !record ? (
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("dsr.previewFailed")}
          description={t("dsr.retryRequest")}
          action={<RetryButton onClick={() => void detailQuery.refetch()} />}
        />
      ) : (
        <>
          <ContentStack>
            {detailQuery.isError && !notFound && (
              <PageFailure
                kind="refresh"
                headingLevel={2}
                title={t("dsr.detailsFailed")}
                description={t("dsr.showingSummary")}
                action={<RetryButton onClick={() => void detailQuery.refetch()} />}
              />
            )}

            <Facts placement="peek">
              <MetadataListItem label={t("dsr.rights")} icon={<Icon icon="oc:tasks" size="sm" color="secondary" />}>
                <Text>{formatRightTypes(record.requestTypes, true)}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("dsr.statutoryDeadline")} icon={<Icon icon="oc:factDate" size="sm" color="secondary" />}>
                <ItemLines>
                  <DsrDeadlineText request={record} />
                  {deadlineModifierNote(record) && (
                    <Text type="supporting" color="secondary">{deadlineModifierNote(record)}</Text>
                  )}
                </ItemLines>
              </MetadataListItem>
              <MetadataListItem label={t("dsr.received")} icon={<Icon icon="oc:markMail" size="sm" color="secondary" />}>
                <Text>
                  <DateText value={record.receivedOn} /> · {intakeChannelLabel(record.intakeChannel)}
                </Text>
              </MetadataListItem>
              <MetadataListItem label={t("dsr.identityVerification")} icon={<Icon icon="oc:markDirectory" size="sm" color="secondary" />}>
                <DsrVerificationText status={record.identityVerificationStatus} closed={isDsrClosed(record)} />
              </MetadataListItem>
              <MetadataListItem label={t("dsr.owner")} icon={<Icon icon="oc:factOwner" size="sm" color="secondary" />}>
                <OwnerField
                  access={access}
                  owner={record.owner}
                  canChange={Boolean(detailQuery.data?.canManage) && !isDsrClosed(record)}
                  onSave={(memberId) => ownerSave.save(record.id, memberId)}
                  onReload={() => ownerSave.reload(record.id)}
                  onAuthFailure={onAccessChange}
                />
              </MetadataListItem>
              {isDsrClosed(record) && record.outcome ? (
                <MetadataListItem label={t("dsr.outcome")} icon={<Icon icon="oc:approved" size="sm" color="secondary" />}>
                  <DsrOutcomeText outcome={record.outcome} answeredLate={record.answeredLate} />
                </MetadataListItem>
              ) : record.art19Applicable ? (
                <MetadataListItem label={t("dsr.shortNotice")} icon={<Icon icon="oc:sent" size="sm" color="secondary" />}>
                  <DsrArt19Text status={record.art19NoticeStatus} />
                </MetadataListItem>
              ) : null}
            </Facts>
          </ContentStack>

          <PeekBlock title={t("dsr.summary")}>
            <WrittenText>{record.summary}</WrittenText>
          </PeekBlock>

          {detail && (
            <PeekBlock title={t("dsr.progress")}>
              <Text hasTabularNumbers>
                {t(detail.anonymisedAt ? "dsr.peekAnonymized" : "dsr.peekProgress", {
                  steps: formatInlineCount(countCompletedSteps(detail.steps)),
                  systems: t("dsr.affected", { count: detail.affectedSystems.length, value: formatInlineCount(detail.affectedSystems.length) }),
                })}
              </Text>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
